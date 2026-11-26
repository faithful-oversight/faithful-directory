// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// unsafeFileError reports a file whose type, mode, owner or symlink status is
// unsafe. It matches ErrInvalid, so a config that points at such a file maps
// to the "invalid" exit code.
type unsafeFileError struct{ msg string }

func (e *unsafeFileError) Error() string        { return e.msg }
func (e *unsafeFileError) Is(target error) bool { return target == ErrInvalid }

func unsafef(format string, a ...any) error { return &unsafeFileError{fmt.Sprintf(format, a...)} }

// maxSecretBytes bounds ReadSecretFile.
const maxSecretBytes = 64 << 10

// errSymlink marks a path whose final component is a symbolic link.
var errSymlink = errors.New("symbolic link")

// openChecked opens path without following a symlink in its final component
// and without blocking on a FIFO (O_NONBLOCK), then verifies the opened handle
// (not the path), so nothing can be swapped in between the check and the
// read; a FIFO, device or directory is rejected before any read. strict adds
// the checks for secrets: no group or world access, a single hard link and a
// parent directory that is not world-writable. Without strict the file must
// merely not be writable by group or others. Ownership must be root or the
// service user.
//
// A symlink is refused unless trusted lists directories and the link, resolved
// once, ends inside one of them (see openResolved). Kubernetes secret volumes
// (..data) and certbot (live/) rely on that.
//
// Windows: O_NOFOLLOW does not exist; a symlink is refused at check time only,
// and neither ownership nor ACLs are inspected, so restrict ACLs separately.
func openChecked(path string, strict bool, trusted []string) (*os.File, error) {
	f, err := openNoFollow(path, strict)
	if err == nil || !errors.Is(err, errSymlink) {
		return f, err
	}
	if len(trusted) == 0 {
		return nil, unsafef("%s is a symbolic link; symlinks are not accepted (list its directory in secrets.trusted_dirs to allow it)", path)
	}
	return openResolved(path, strict, trusted)
}

// openNoFollow is the strict open of a single path; errSymlink is returned for
// a symlink.
func openNoFollow(path string, strict bool) (*os.File, error) {
	if err := preOpenCheck(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow|nonBlock, 0) // #nosec G304 -- operator-supplied path; checked below on the open handle
	if err != nil {
		if isSymlinkOpenError(err) {
			return nil, errSymlink
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if cerr := checkHandle(path, fi, strict); cerr != nil {
		_ = f.Close()
		return nil, cerr
	}
	return f, nil
}

// openResolved resolves every symlink in path once and opens the result with
// the normal checks (O_NOFOLLOW on the final component, regular file, owner,
// mode, and for secrets one link and a safe parent directory). The resolved
// target must lie inside a trusted directory, so a link cannot point a secret
// read at, or a config load into, a location the operator did not name.
// Anyone who can write inside a trusted directory can still redirect the
// link, so trusted directories must be writable only by root or the service
// user.
func openResolved(path string, strict bool, trusted []string) (*os.File, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, unsafef("%s is a symbolic link that cannot be resolved: %v", path, err)
	}
	if !insideAny(target, trusted) {
		return nil, unsafef("%s resolves to %s, which is outside secrets.trusted_dirs", path, target)
	}
	f, err := openNoFollow(target, strict)
	if errors.Is(err, errSymlink) { // swapped for a link after resolving
		return nil, unsafef("%s resolves to %s, which became a symbolic link", path, target)
	}
	return f, err
}

// insideAny reports whether the resolved path p is inside one of dirs. Each
// directory is resolved too, so a trusted /var/run/secrets that is itself a
// link still matches. A directory that cannot be resolved matches nothing.
func insideAny(p string, dirs []string) bool {
	for _, d := range dirs {
		// Re-checked here because FD_SECRETS_TRUSTED_DIRS also reaches the
		// configuration file's symlink check before Validate runs.
		if !filepath.IsAbs(d) || isRootPath(d) {
			continue
		}
		rd, err := filepath.EvalSymlinks(d)
		if err != nil || isRootPath(rd) {
			continue
		}
		rel, err := filepath.Rel(rd, p)
		if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return true
	}
	return false
}

func checkHandle(path string, fi os.FileInfo, strict bool) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	perm := fi.Mode().Perm()
	if strict && perm&0o077 != 0 {
		return unsafef("%s has mode %04o; group and world access must be removed (chmod 0600)", path, perm)
	}
	if !strict && perm&0o022 != 0 {
		return unsafef("%s has mode %04o; it must not be writable by group or others", path, perm)
	}
	if err := checkOwner(path, fi); err != nil {
		return &unsafeFileError{err.Error()}
	}
	if !strict {
		return nil
	}
	if err := checkLinks(path, fi); err != nil {
		return &unsafeFileError{err.Error()}
	}
	return checkParentDir(path)
}

// checkParentDir refuses a secret in a directory that anyone can write to
// without the sticky bit: they could rename the file away and plant another.
func checkParentDir(path string) error {
	dir := filepath.Dir(path)
	di, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if m := di.Mode(); m.Perm()&0o002 != 0 && m&os.ModeSticky == 0 {
		return unsafef("directory %s is world-writable without the sticky bit; secret files must not live there", dir)
	}
	return nil
}

// CheckSecretFilePerms verifies that path is a regular file, not a symlink,
// owned by root or the service user and inaccessible to group and others.
func CheckSecretFilePerms(path string) error { return CheckSecretFilePermsTrusted(path, nil) }

// CheckSecretFilePermsTrusted is CheckSecretFilePerms that also accepts a
// symlink resolving into one of the trusted directories.
func CheckSecretFilePermsTrusted(path string, trusted []string) error {
	f, err := openChecked(path, true, trusted)
	if err != nil {
		return fmt.Errorf("secret file: %w", err)
	}
	return f.Close()
}

// ReadSecretFile reads a secret from a file. The checks of
// CheckSecretFilePerms are applied to the handle that is read, so there is no
// window between check and use. Trailing newlines are trimmed. The caller
// owns the returned slice and should avoid logging it.
func ReadSecretFile(path string) ([]byte, error) { return ReadSecretFileTrusted(path, nil) }

// ReadSecretFileTrusted is ReadSecretFile that also accepts a symlink
// resolving into one of the trusted directories (secrets.trusted_dirs).
func ReadSecretFileTrusted(path string, trusted []string) ([]byte, error) {
	f, err := openChecked(path, true, trusted)
	if err != nil {
		return nil, fmt.Errorf("secret file: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	if len(b) > maxSecretBytes {
		return nil, errors.New("secret file " + path + " is too large")
	}
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b, nil
}

// isRootPath reports whether p, once cleaned, is a filesystem or volume root:
// "/", "/.", "//", "/tmp/..", and on Windows "C:\\" or a bare UNC share root.
func isRootPath(p string) bool {
	c := filepath.Clean(p)
	rest := c[len(filepath.VolumeName(c)):]
	return rest == "" || rest == string(filepath.Separator)
}
