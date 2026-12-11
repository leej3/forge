package workspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.kenn.io/forge/internal/procutil"
	"go.kenn.io/kwt/worktree"
)

// ChildRemovalConflict describes a local checkout whose removal cannot be
// admitted. Remote URLs and transport diagnostics can contain credentials.
type ChildRemovalConflict struct{ Path, Reason string }

func (e *ChildRemovalConflict) Error() string {
	return fmt.Sprintf("cannot remove %q: %s", e.Path, e.Reason)
}

type removalDirectory struct {
	path string
	info os.FileInfo
}
type childRemovalPlan struct {
	root, registration string
	force              bool
	installed          int
	directories        []removalDirectory
	verifiedObjects    map[string]bool
}

func removalGit(ctx context.Context, cwd string, args ...string) (string, error) {
	cmd := workspaceGitCommand(ctx, cwd, gitArgsWithoutHooks(args...)...)
	out, err := procutil.Output(ctx, cmd, "git subprocess capacity")
	return string(out), err
}

func (p *childRemovalPlan) independentPath(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	canonical, err := filepath.EvalSymlinks(path)
	return err == nil && !removalPathWithin(p.root, canonical) && !removalPathWithin(p.registration, canonical)
}

func removalPathWithin(parent, path string) bool {
	relative, err := filepath.Rel(parent, path)
	return err == nil && (relative == "." || filepath.IsLocal(relative))
}

func planWorkspaceRemoval(ctx context.Context, scope *worktree.Scope, ws *Workspace, reg worktree.Registration, force bool) (worktree.RemovalRequest, *childRemovalPlan, error) {
	req := worktree.RemovalRequest{Path: ws.WorktreePath, Force: force, IncludeIgnored: true, Authority: worktree.ExactRegisteredPath}
	// Let kwt enforce the usual admission rules and distinguish clean
	// checkouts with populated modules from other failures.
	probe := req
	probe.Claim = func(context.Context, func() error, func() (worktree.RemovalResult, error)) (bool, error) {
		return false, nil
	}
	_, err := scope.Remove(ctx, probe)
	if err != nil {
		condition, ok := errors.AsType[*worktree.ConditionError](err)
		if !ok || condition.Reason != worktree.ReasonInitializedSubmodule {
			return req, nil, err
		}
	}
	root, err := filepath.EvalSymlinks(ws.WorktreePath)
	if err != nil {
		return req, nil, err
	}
	admin, err := filepath.EvalSymlinks(reg.GitDir)
	if err != nil {
		return req, nil, err
	}
	plan := &childRemovalPlan{root: root, registration: admin, force: force}
	if err := plan.inspect(ctx, root, admin); err != nil {
		return req, nil, err
	}
	if plan.installed > 0 {
		req.Force = true // Native Git requires this even for a verified, clean submodule.
		if !force {
			req.Conditions = &worktree.RemovalConditions{RequireClean: true, IncludeIgnored: true, ExpectedGitDir: reg.GitDir}
		}
		req.Identity = workspaceIdentity(ws)
		req.Authority = worktree.MatchingIdentity
		if err := scope.WithIdentity(ctx, ws.WorktreePath, req.Identity, func(*worktree.Scope) error { return nil }); err != nil {
			return req, nil, plan.refuse(root, "workspace ownership marker no longer matches")
		}
	}
	return req, plan, nil
}

func (p *childRemovalPlan) refuse(path, reason string) error {
	name, _ := filepath.Rel(p.root, path)
	return &ChildRemovalConflict{name, reason}
}

func (p *childRemovalPlan) inspect(ctx context.Context, parent, admin string) error {
	if p.force {
		// An untracked nested repository can own a sibling checkout. Git's
		// forced recursive unlink cannot establish ownership of that repository.
		untracked, err := removalGit(ctx, parent, "ls-files", "--others", "--directory", "-z")
		if err != nil {
			return p.refuse(parent, "cannot inspect untracked paths")
		}
		for name := range strings.SplitSeq(untracked, "\x00") {
			if !strings.HasSuffix(name, "/") || !filepath.IsLocal(name) {
				continue
			}
			err := filepath.WalkDir(filepath.Join(parent, name), func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if d.Name() == ".git" {
					return p.refuse(path, "untracked nested repository has no verified workspace registration")
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	entries, err := removalGit(ctx, parent, "ls-files", "--stage", "-z")
	if err != nil {
		return p.refuse(parent, "cannot inspect the Git index")
	}
	knownModules := map[string]bool{}
	modulesDir := filepath.Join(admin, "modules")
	for entry := range strings.SplitSeq(entries, "\x00") {
		meta, name, ok := strings.Cut(entry, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 || fields[0] != "160000" {
			continue
		}
		if !filepath.IsLocal(name) {
			return p.refuse(parent, "invalid submodule path")
		}
		child := filepath.Join(parent, name)
		physical, err := filepath.EvalSymlinks(child)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || child != physical {
			return p.refuse(child, "submodule path redirects outside its checkout")
		}
		_, err = os.Lstat(filepath.Join(child, ".git"))
		if errors.Is(err, os.ErrNotExist) {
			files, err := os.ReadDir(child)
			if err != nil || len(files) > 0 && !p.force {
				return p.refuse(child, "uninstalled submodule contains local files")
			}
			continue
		}
		if err != nil {
			return p.refuse(child, "cannot inspect Git metadata")
		}
		paths, err := removalGit(ctx, child, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-dir", "--git-common-dir")
		parts := strings.Split(strings.TrimSuffix(paths, "\n"), "\n")
		if err != nil || len(parts) != 3 || parts[0] != child {
			return p.refuse(child, "cannot identify child checkout")
		}
		childAdmin, err := filepath.EvalSymlinks(parts[1])
		if err != nil || parts[2] != childAdmin || (childAdmin != filepath.Join(child, ".git") && !removalPathWithin(modulesDir, childAdmin)) {
			return p.refuse(child, "child Git directory is shared or outside this workspace")
		}
		trees, err := removalGit(ctx, child, "worktree", "list", "--porcelain", "-z")
		if err != nil || (!strings.HasPrefix(trees, "worktree "+child+"\x00") && !strings.HasPrefix(trees, "worktree "+childAdmin+"\x00")) || strings.Contains(trees, "\x00worktree ") {
			return p.refuse(child, "child repository has another worktree")
		}
		p.installed++
		knownModules[childAdmin] = true
		if !p.force {
			if err := p.verifyChild(ctx, child, childAdmin, fields[1]); err != nil {
				return err
			}
		}
		if err := p.inspect(ctx, child, childAdmin); err != nil {
			return err
		}
		if err := p.inspectObjectDirectories(child, childAdmin); err != nil {
			return err
		}
	}
	// An absorbed module may survive deinit or removal from the index with
	// local refs or annex content. Never quietly remove its unverified store.
	{
		err := filepath.WalkDir(modulesDir, func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) && path == modulesDir {
				return nil
			}
			if err != nil {
				return err
			}
			if d.IsDir() && knownModules[path] {
				return filepath.SkipDir
			}
			if p.force {
				// Git may retain absorbed module repositories after deinit. Their
				// linked-worktree registrations belong to other checkouts.
				if d.IsDir() && d.Name() == "objects" && filepath.Base(filepath.Dir(path)) == "annex" {
					if err := p.inspectObjectDirectories(parent, filepath.Dir(filepath.Dir(path))); err != nil {
						return err
					}
					return filepath.SkipDir
				}
				if d.IsDir() && d.Name() == "worktrees" {
					links, err := os.ReadDir(path)
					if err != nil || len(links) > 0 {
						return p.refuse(parent, "uninstalled child has other worktree registrations")
					}
				}
			} else if !d.IsDir() {
				return p.refuse(parent, "unverified local submodule metadata remains")
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *childRemovalPlan) verifyChild(ctx context.Context, child, admin, expected string) error {
	head, err := removalGit(ctx, child, "rev-parse", "HEAD")
	if err != nil || strings.TrimSpace(head) != expected {
		return p.refuse(child, "checked-out commit differs from the saved submodule")
	}
	status, err := removalGit(ctx, child, "--no-optional-locks", "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z", "--ignored", "--untracked-files=all", "--ignore-submodules=none")
	if err != nil || status != "" {
		return p.refuse(child, "contains unsaved, untracked, or ignored files")
	}
	flags, err := removalGit(ctx, child, "ls-files", "-v", "-z")
	if err != nil {
		return p.refuse(child, "cannot verify indexed files")
	}
	for file := range strings.SplitSeq(flags, "\x00") {
		if file != "" && file[0] != 'H' {
			return p.refuse(child, "index has entries excluded from ordinary change detection")
		}
	}
	names, err := removalGit(ctx, child, "remote")
	if err != nil {
		return p.refuse(child, "cannot list recovery remotes")
	}
	var advertised strings.Builder
	var contentRemotes []removalRemote
	for _, name := range strings.Split(strings.TrimSpace(names), "\n") {
		if name == "" || strings.HasPrefix(name, "-") {
			continue
		}
		raw, err := removalGit(ctx, child, "remote", "get-url", name)
		if err != nil {
			continue
		}
		store, independent := p.independentGitRemote(ctx, child, strings.TrimSpace(raw))
		if !independent {
			// A directory special remote has no Git transport. Check its
			// actual configured location before counting a copy there.
			if dir := p.independentDirectoryRemote(ctx, child, name); dir != "" {
				contentRemotes = append(contentRemotes, removalRemote{name: name, directory: dir})
			}
			continue
		}
		contentRemotes = append(contentRemotes, removalRemote{name: name, store: store})
		probe, cancel := context.WithTimeout(ctx, 10*time.Second)
		refs, err := removalGit(probe, child, "-c", "core.sshCommand=ssh -oBatchMode=yes -oConnectTimeout=8", "-c", "protocol.allow=never", "-c", "protocol.file.allow=always", "-c", "protocol.http.allow=always", "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always", "ls-remote", "--refs", name)
		cancel()
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(refs, "\n") {
			if oid, _, ok := strings.Cut(line, "\t"); ok {
				fmt.Fprintln(&advertised, oid)
			}
		}
	}
	if advertised.Len() == 0 {
		return p.refuse(child, "no independent Git remote confirms the saved history")
	}
	// Only advertised commits that exist locally can prove reachability
	// without fetching. Check all local refs and reflogs in one traversal.
	cmd := workspaceGitCommand(ctx, child, "cat-file", "--batch-check=%(objectname) %(objecttype)")
	cmd.Stdin = strings.NewReader(advertised.String())
	objects, err := procutil.Output(ctx, cmd, "git subprocess capacity")
	if err != nil {
		return p.refuse(child, "cannot compare origin history")
	}
	var tips strings.Builder
	for line := range strings.SplitSeq(string(objects), "\n") {
		oid, kind, ok := strings.Cut(line, " ")
		if ok && (kind == "commit" || kind == "tag") {
			fmt.Fprintln(&tips, "^"+oid)
		}
	}
	for {
		cmd = workspaceGitCommand(ctx, child, "rev-list", "--max-count=1", "--all", "--reflog", "HEAD", "--stdin")
		cmd.Stdin = strings.NewReader(tips.String())
		unique, err := procutil.Output(ctx, cmd, "git subprocess capacity")
		if err != nil {
			return p.refuse(child, "cannot compare local Git history")
		}
		oid := strings.TrimSpace(string(unique))
		if oid == "" {
			break
		}
		// A local source may have advanced past the submodule's last fetch.
		// A durable source ref containing this commit protects its ancestry.
		found := false
		for _, remote := range contentRemotes {
			if remote.store == "" {
				continue
			}
			refs, err := removalGit(ctx, remote.store, "for-each-ref", "--count=1", "--format=%(refname)", "--contains", oid)
			if err == nil && strings.TrimSpace(refs) != "" {
				found = true
				break
			}
		}
		if !found {
			return p.refuse(child, "local commits or reflog history cannot be recovered from verified remotes")
		}
		fmt.Fprintln(&tips, "^"+oid)
	}

	fsck, err := removalGit(ctx, child, "fsck", "--connectivity-only", "--unreachable", "--no-progress")
	if err != nil || strings.Contains(fsck, "unreachable commit ") || strings.Contains(fsck, "unreachable tag ") {
		return p.refuse(child, "contains unverified Git objects or unreachable local history")
	}
	if _, err := os.Stat(filepath.Join(admin, "annex")); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, name := range []string{"tmp", "bad", "othertmp"} {
		entries, err := os.ReadDir(filepath.Join(admin, "annex", name))
		if !errors.Is(err, os.ErrNotExist) && (err != nil || len(entries) > 0) {
			return p.refuse(child, "annex contains unfinished or quarantined data")
		}
	}
	keys, err := removalGit(ctx, child, "annex", "findkeys", "--print0")
	if err != nil {
		return p.refuse(child, "cannot enumerate resident annex keys")
	}
	if keys == "" {
		return nil
	}
	pending := strings.Split(strings.TrimSuffix(keys, "\x00"), "\x00")
	slices.Sort(pending)
	pending = slices.Compact(pending)
	localPaths := (removalRemote{store: child}).localContentPaths(ctx, child, pending)
	if len(localPaths) != len(pending) {
		return p.refuse(child, "cannot identify local annex object files")
	}
	if p.verifiedObjects == nil {
		p.verifiedObjects = make(map[string]bool)
	}
	for _, path := range localPaths {
		path, err := filepath.EvalSymlinks(path)
		if err != nil || !removalPathWithin(filepath.Join(admin, "annex", "objects"), path) {
			return p.refuse(child, "local annex data is missing or outside its worktree store")
		}
		p.verifiedObjects[path] = true
	}
	for _, remote := range contentRemotes {
		probe, cancel := context.WithTimeout(ctx, 30*time.Second)
		cmd := workspaceGitCommand(probe, child, gitArgsWithoutHooks("-c", "core.sshCommand=ssh -oBatchMode=yes -oConnectTimeout=8", "-c", "annex.ssh-options=-oBatchMode=yes -oConnectTimeout=8", "annex", "checkpresentkey", "--batch", "-z", remote.name)...)
		cmd.Stdin = strings.NewReader(strings.Join(pending, "\x00") + "\x00")
		out, err := procutil.Output(probe, cmd, "git subprocess capacity")
		cancel()
		answers := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if err != nil || len(answers) != len(pending) {
			continue
		}
		missing := pending[:0]
		if !strings.Contains(string(out), "1\n") {
			continue
		}
		locations := remote.localContentPaths(ctx, child, pending)
		for i, answer := range answers {
			if answer != "1" || locations != nil && (len(locations) != len(pending) || !p.independentPath(locations[i])) {
				missing = append(missing, pending[i])
			}
		}
		pending = missing
		if len(pending) == 0 {
			return nil
		}
	}
	return p.refuse(child, "resident annex data has no verified copy on an independent configured remote")
}

type removalRemote struct{ name, store, directory string }

// Verify the actual backing paths of local copies. A configured sibling can
// otherwise resolve to a symlink into the workspace that is about to disappear.
func (r removalRemote) localContentPaths(ctx context.Context, child string, keys []string) []string {
	var dir string
	var args []string
	switch {
	case r.store != "":
		dir = r.store
		args = []string{"annex", "contentlocation", "--batch", "-z"}
	case r.directory != "":
		dir = child
		args = []string{"annex", "examinekey", "--batch", "-z", "--format", "${hashdirlower}${key}/${key}\n"}
	default:
		return nil // HTTP and SSH use git-annex's direct presence check.
	}
	cmd := workspaceGitCommand(ctx, dir, gitArgsWithoutHooks(args...)...)
	cmd.Stdin = strings.NewReader(strings.Join(keys, "\x00") + "\x00")
	out, err := procutil.Output(ctx, cmd, "git subprocess capacity")
	if err != nil {
		return []string{}
	}
	paths := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	for i, path := range paths {
		base := dir
		if r.directory != "" {
			base = r.directory
		}
		if !filepath.IsLocal(path) {
			paths[i] = ""
			continue
		}
		paths[i] = filepath.Join(base, path)
	}
	return paths
}

// Directory special remotes can hold the only recovery copy even when Git
// history is hosted separately. Other special remotes need an ownership policy.
func (p *childRemovalPlan) independentDirectoryRemote(ctx context.Context, child, name string) string {
	path, err := removalGit(ctx, child, "config", "--path", "--get", "remote."+name+".annex-directory")
	if err != nil {
		return ""
	}
	path = strings.TrimSpace(path)
	if !filepath.IsAbs(path) {
		path = filepath.Join(child, path)
	}
	if !p.independentPath(path) {
		return ""
	}
	info, err := removalGit(ctx, child, "annex", "info", "--fast", "--json", name)
	var details struct {
		Type, Directory, Encryption, Chunking string
		Success                               bool
	}
	if err != nil || json.Unmarshal([]byte(info), &details) != nil || !details.Success || details.Type != "directory" || details.Encryption != "none" || details.Chunking != "none" {
		return ""
	}
	if !filepath.IsAbs(details.Directory) {
		details.Directory = filepath.Join(child, details.Directory)
	}
	if !p.independentPath(details.Directory) {
		return ""
	}
	return details.Directory
}

func (p *childRemovalPlan) independentGitRemote(ctx context.Context, child, raw string) (string, bool) {
	if raw == "" || strings.Contains(raw, "::") {
		return "", false
	}
	if !filepath.IsAbs(raw) {
		origin, err := url.Parse(raw)
		if err == nil && (origin.Scheme == "http" || origin.Scheme == "https" || origin.Scheme == "ssh") {
			return "", origin.Host != ""
		}
		if err == nil && origin.Scheme == "file" && (origin.Host == "" || origin.Host == "localhost") {
			raw = origin.Path
		} else if host, repo, ok := strings.Cut(raw, ":"); ok && !strings.Contains(host, "/") && host != "" && repo != "" && !strings.Contains(raw, "://") {
			return "", true
		} else if strings.Contains(raw, "://") {
			return "", false
		} else {
			raw = filepath.Join(child, raw)
		}
	}
	store, err := removalGit(ctx, raw, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", false
	}
	store, err = filepath.EvalSymlinks(strings.TrimSpace(store))
	if err != nil || !p.independentPath(store) || !p.independentPath(filepath.Join(store, "objects")) {
		return "", false
	}
	if path := filepath.Join(store, "annex", "objects"); !p.independentPath(path) {
		if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			return "", false
		}
	}
	_, err = os.Stat(filepath.Join(store, "objects", "info", "alternates"))
	if !errors.Is(err, os.ErrNotExist) || !p.independentPath(raw) {
		return "", false
	}
	if filepath.Clean(raw) == store && filepath.Base(store) == ".git" {
		raw = filepath.Dir(store)
	}
	return raw, true
}

// git-annex freezes its object directories. Git cannot unlink files in a
// frozen directory; only restore owner access on the verified directories.
// Content files may be hardlinked to other repositories and are never chmod'ed.
func (p *childRemovalPlan) inspectObjectDirectories(child, admin string) error {
	objects := filepath.Join(admin, "annex", "objects")
	canonical, err := filepath.EvalSymlinks(objects)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || canonical != objects {
		return p.refuse(child, "annex object store redirects outside this workspace")
	}
	return filepath.WalkDir(objects, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return p.refuse(child, "annex object store contains a symbolic link")
		}
		if !d.IsDir() {
			// findkeys reads annex metadata and may omit physical objects
			// after a crash or manual transfer. Never discard unverified data.
			if !p.force && !p.verifiedObjects[path] {
				return p.refuse(child, "unverified file remains in local annex object storage")
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0700 != 0700 {
			p.directories = append(p.directories, removalDirectory{path, info})
		}
		return nil
	})
}

func (p *childRemovalPlan) allowUnlink() error {
	for _, d := range p.directories {
		f, err := os.Open(d.path)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err == nil && (!os.SameFile(d.info, info) || !info.IsDir()) {
			err = errors.New("annex directory changed during deletion")
		}
		if err == nil {
			err = f.Chmod(info.Mode().Perm() | 0700)
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
