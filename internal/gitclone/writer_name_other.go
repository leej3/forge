//go:build !darwin

package gitclone

func kernelRulesOutGit(int32) bool { return false }
