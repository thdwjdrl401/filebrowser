package settings

import (
	"path/filepath"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Private paths are the folders listed under a source's privatePaths. This file
// only answers where they are; who may enter them is decided in the state package.

// PrivatePathParts splits a slash-separated path into NFC-normalized segments.
func PrivatePathParts(path string) []string {
	var parts []string
	for _, part := range strings.Split(strings.ReplaceAll(path, "\\", "/"), "/") {
		if part != "" && part != "." {
			parts = append(parts, norm.NFC.String(part))
		}
	}
	return parts
}

// PrivatePathsFor returns the private folders of the source rooted at sourcePath.
func PrivatePathsFor(sourcePath string) [][]string {
	source, ok := Config.Server.SourceMap[sourcePath]
	if !ok || source == nil {
		return nil
	}
	var paths [][]string
	for _, configured := range source.Config.PrivatePaths {
		// An empty entry would make the whole source private; ignore it.
		if parts := PrivatePathParts(configured); len(parts) > 0 {
			paths = append(paths, parts)
		}
	}
	return paths
}

func hasPartsPrefix(parts, prefix []string) bool {
	if len(parts) < len(prefix) {
		return false
	}
	for i := range prefix {
		if parts[i] != prefix[i] {
			return false
		}
	}
	return true
}

// InPrivatePath reports whether parts names a private folder of the source or
// something inside one.
func InPrivatePath(sourcePath string, parts []string) bool {
	for _, private := range PrivatePathsFor(sourcePath) {
		if hasPartsPrefix(parts, private) {
			return true
		}
	}
	return false
}

// HoldsPrivatePath reports whether parts names a private folder of the source or
// one of its ancestors. Moving, renaming or deleting such a path would carry the
// private folder along, out from under the configured path.
func HoldsPrivatePath(sourcePath string, parts []string) bool {
	for _, private := range PrivatePathsFor(sourcePath) {
		if hasPartsPrefix(private, parts) {
			return true
		}
	}
	return false
}

// AbovePrivatePath reports whether parts names a strict ancestor of a private folder.
func AbovePrivatePath(sourcePath string, parts []string) bool {
	for _, private := range PrivatePathsFor(sourcePath) {
		if len(parts) < len(private) && hasPartsPrefix(private, parts) {
			return true
		}
	}
	return false
}

// privateRealPathParts returns the source that realPath belongs to and its path
// below the source root. The source root is symlink-resolved first, because
// realPath normally is.
func privateRealPathParts(realPath string) (sourcePath string, parts []string, ok bool) {
	for _, source := range Config.Server.Sources {
		if source == nil || len(source.Config.PrivatePaths) == 0 {
			continue
		}
		roots := []string{source.Path}
		if resolved, err := filepath.EvalSymlinks(source.Path); err == nil && resolved != source.Path {
			roots = append(roots, resolved)
		}
		for _, root := range roots {
			rel, err := filepath.Rel(root, realPath)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue
			}
			if rel == "." {
				rel = ""
			}
			return source.Path, PrivatePathParts(filepath.ToSlash(rel)), true
		}
	}
	return "", nil, false
}

// RealPathInPrivatePath is InPrivatePath for a filesystem path.
func RealPathInPrivatePath(realPath string) bool {
	sourcePath, parts, ok := privateRealPathParts(realPath)
	return ok && InPrivatePath(sourcePath, parts)
}

// RealPathHoldsPrivatePath is HoldsPrivatePath for a filesystem path.
func RealPathHoldsPrivatePath(realPath string) bool {
	sourcePath, parts, ok := privateRealPathParts(realPath)
	return ok && HoldsPrivatePath(sourcePath, parts)
}

// RealPathAbovePrivatePath is AbovePrivatePath for a filesystem path.
func RealPathAbovePrivatePath(realPath string) bool {
	sourcePath, parts, ok := privateRealPathParts(realPath)
	return ok && AbovePrivatePath(sourcePath, parts)
}
