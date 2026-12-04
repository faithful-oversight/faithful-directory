// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// withDeadline fails the test instead of hanging when f blocks.
func withDeadline(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("call blocked on a FIFO")
	}
}

func TestRound2FIFONeverBlocks(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	withDeadline(t, func() {
		if _, err := Load(fifo, nil); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("FIFO config accepted or wrong error: %v", err)
		}
	})
	withDeadline(t, func() {
		if _, err := ReadSecretFile(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("FIFO secret accepted or wrong error: %v", err)
		}
	})
	withDeadline(t, func() {
		if err := CheckSecretFilePerms(fifo); err == nil {
			t.Error("FIFO secret passed the permission check")
		}
	})
	// A config naming a FIFO as its TLS key must fail validation, not hang.
	withDeadline(t, func() {
		_, err := decode(t, `{"server":{"tls_cert_file":`+quote(fifo)+`,"tls_key_file":`+quote(fifo)+`}}`)
		if err == nil {
			t.Error("config naming a FIFO key accepted")
		}
	})
}

func TestRound2RegularFilesStillReadable(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "s", "value\n", 0o600)
	b, err := ReadSecretFile(p)
	if err != nil || string(b) != "value" {
		t.Fatalf("ReadSecretFile = %q, %v", b, err)
	}
}

func TestRound2HardLinkedSecretRejected(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "s", "x", 0o600)
	if err := os.Link(p, filepath.Join(dir, "alias")); err != nil {
		t.Skipf("hard links unsupported: %v", err)
	}
	for name, f := range map[string]func() error{
		"read":  func() error { _, err := ReadSecretFile(p); return err },
		"check": func() error { return CheckSecretFilePerms(p) },
	} {
		err := f()
		if err == nil || !strings.Contains(err.Error(), "hard links") || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: hard-linked secret accepted or wrong error: %v", name, err)
		}
	}
	// Configuration files may be hard linked; only secrets are strict.
	c := writeFile(t, dir, "c.json", `{"server":{"dev_mode":true}}`, 0o600)
	if err := os.Link(c, filepath.Join(dir, "c2.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(c, nil); err != nil {
		t.Errorf("hard-linked config rejected: %v", err)
	}
}

func TestRound2WorldWritableParentRejected(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, open, "s", "x", 0o600)
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func() error{
		func() error { _, err := ReadSecretFile(p); return err },
		func() error { return CheckSecretFilePerms(p) },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "world-writable") || !errors.Is(err, ErrInvalid) {
			t.Errorf("secret in a world-writable directory accepted: %v", err)
		}
	}
	// The sticky bit (as on /tmp) makes the directory acceptable.
	if err := os.Chmod(open, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(p); err != nil {
		t.Errorf("secret in a sticky directory rejected: %v", err)
	}
	// Group-writable (not world-writable) parents stay acceptable.
	if err := os.Chmod(open, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(p); err != nil {
		t.Errorf("secret in a group-writable directory rejected: %v", err)
	}
	// A world-writable parent does not matter for the (non-strict) config file.
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	c := writeFile(t, open, "c.json", `{"server":{"dev_mode":true}}`, 0o600)
	if _, err := Load(c, nil); err != nil {
		t.Errorf("config in a world-writable directory rejected: %v", err)
	}
}

// k8sVolume builds the layout of a Kubernetes secret volume:
// vol/key -> ..data/key, vol/..data -> ..2026_11_24, and the target file in the
// timestamped directory.
func k8sVolume(t *testing.T, mode os.FileMode) (root, vol, link string) {
	t.Helper()
	root = t.TempDir()
	vol = filepath.Join(root, "vol")
	ts := filepath.Join(vol, "..2026_11_24")
	if err := os.MkdirAll(ts, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, ts, "key", "volume-secret\n", mode)
	if err := os.Symlink("..2026_11_24", filepath.Join(vol, "..data")); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(vol, "key")
	if err := os.Symlink(filepath.Join("..data", "key"), link); err != nil {
		t.Fatal(err)
	}
	return root, vol, link
}

func TestRound3SymlinkedSecretTrustedDirs(t *testing.T) {
	root, vol, link := k8sVolume(t, 0o600)

	// Default (no trusted directories): refused, as before.
	for name, f := range map[string]func() error{
		"read":  func() error { _, err := ReadSecretFile(link); return err },
		"check": func() error { return CheckSecretFilePerms(link) },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "symbolic link") || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: untrusted symlink accepted or wrong error: %v", name, err)
		}
	}
	// Trusted: the volume directory, or a parent of it.
	for _, trusted := range [][]string{{vol}, {root}, {"/nonexistent-dir", vol}} {
		b, err := ReadSecretFileTrusted(link, trusted)
		if err != nil || string(b) != "volume-secret" {
			t.Errorf("trusted %v: %q, %v", trusted, b, err)
		}
		if err := CheckSecretFilePermsTrusted(link, trusted); err != nil {
			t.Errorf("trusted %v: check: %v", trusted, err)
		}
	}
	// A trusted directory that is itself reached through a link still matches.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(vol, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFileTrusted(link, []string{alias}); err != nil {
		t.Errorf("symlinked trusted dir: %v", err)
	}
	// Refused: the target is outside every trusted directory.
	other := t.TempDir()
	for _, trusted := range [][]string{{other}, {"/nonexistent-dir"}, {filepath.Join(vol, "sub")}} {
		if _, err := ReadSecretFileTrusted(link, trusted); err == nil || !strings.Contains(err.Error(), "outside secrets.trusted_dirs") {
			t.Errorf("trusted %v: %v", trusted, err)
		}
	}
	// A sibling directory sharing the prefix of a trusted one is not inside it.
	sibling := vol + "-evil"
	if err := os.MkdirAll(sibling, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, sibling, "key", "x", 0o600)
	evil := filepath.Join(vol, "evil")
	if err := os.Symlink(filepath.Join(sibling, "key"), evil); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFileTrusted(evil, []string{vol}); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("prefix-sibling target accepted: %v", err)
	}
	// An escape through ".." inside the volume resolves outside and is refused.
	esc := filepath.Join(vol, "esc")
	if err := os.Symlink(filepath.Join("..", "..", filepath.Base(other), "k"), esc); err == nil {
		if _, err := ReadSecretFileTrusted(esc, []string{vol}); err == nil {
			t.Error("escaping link accepted")
		}
	}
	// Dangling link.
	dangling := filepath.Join(vol, "dangling")
	if err := os.Symlink("nowhere", dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFileTrusted(dangling, []string{vol}); err == nil {
		t.Error("dangling link accepted")
	}
}

// Trusting a directory relaxes only where a link may point. The target still
// has to pass every handle check.
func TestRound3TrustedSymlinkTargetStillChecked(t *testing.T) {
	_, vol, link := k8sVolume(t, 0o644)
	if _, err := ReadSecretFileTrusted(link, []string{vol}); err == nil || !strings.Contains(err.Error(), "mode 0644") {
		t.Errorf("group-readable target accepted: %v", err)
	}
	_, vol, link = k8sVolume(t, 0o600)
	target := filepath.Join(vol, "..2026_11_24", "key")
	if err := os.Link(target, filepath.Join(vol, "second-name")); err != nil {
		t.Skipf("hard links unsupported: %v", err)
	}
	if _, err := ReadSecretFileTrusted(link, []string{vol}); err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Errorf("hard-linked target accepted: %v", err)
	}
	// A FIFO behind a trusted link must not block.
	_, vol, _ = k8sVolume(t, 0o600)
	fifo := filepath.Join(vol, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	fl := filepath.Join(vol, "fifolink")
	if err := os.Symlink("fifo", fl); err != nil {
		t.Fatal(err)
	}
	withDeadline(t, func() {
		if _, err := ReadSecretFileTrusted(fl, []string{vol}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("FIFO behind a link: %v", err)
		}
	})
	// A world-writable directory holding the target file is refused.
	_, vol, link = k8sVolume(t, 0o600)
	if err := os.Chmod(filepath.Join(vol, "..2026_11_24"), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFileTrusted(link, []string{vol}); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Errorf("world-writable target directory accepted: %v", err)
	}
}

func TestRound3TrustedDirsConfig(t *testing.T) {
	root, vol, link := k8sVolume(t, 0o600)
	_ = root
	cfgJSON := func(trusted string) string {
		return `{"server":{"dev_mode":true},"secrets":{"session_key_file":` + quote(link) + trusted + `}}`
	}
	if _, err := decode(t, cfgJSON("")); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("symlinked secret without trusted_dirs: %v", err)
	}
	cfg, err := decode(t, cfgJSON(`,"trusted_dirs":[`+quote(vol)+`]`))
	if err != nil {
		t.Fatalf("symlinked secret under trusted_dirs: %v", err)
	}
	if len(cfg.Secrets.TrustedDirs) != 1 {
		t.Errorf("TrustedDirs = %v", cfg.Secrets.TrustedDirs)
	}
	for _, bad := range []string{`""`, `"relative/dir"`, `"/"`} {
		if _, err := decode(t, cfgJSON(`,"trusted_dirs":[`+bad+`]`)); err == nil || !strings.Contains(err.Error(), "trusted_dirs[0]") {
			t.Errorf("trusted_dirs %s: %v", bad, err)
		}
	}
	// The environment can set the list too.
	cfg, err = Decode(strings.NewReader(`{"server":{"dev_mode":true},"secrets":{"session_key_file":`+quote(link)+`}}`),
		[]string{"FD_SECRETS_TRUSTED_DIRS=" + vol + string(os.PathListSeparator) + "/etc/faithful-directory"})
	if err != nil || len(cfg.Secrets.TrustedDirs) != 2 {
		t.Errorf("env trusted dirs: %v %v", cfg, err)
	}
}

// A symlinked configuration file (a ConfigMap volume) loads only when the
// operator lists its directory in FD_SECRETS_TRUSTED_DIRS; the file cannot
// authorize its own location.
func TestRound3SymlinkedConfigFile(t *testing.T) {
	_, vol, _ := k8sVolume(t, 0o600)
	writeFile(t, filepath.Join(vol, "..2026_11_24"), "config.json",
		`{"server":{"dev_mode":true},"secrets":{"trusted_dirs":[`+quote(vol)+`]}}`, 0o600)
	link := filepath.Join(vol, "config.json")
	if err := os.Symlink(filepath.Join("..data", "config.json"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link, nil); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlinked config without operator trust: %v", err)
	}
	if _, err := Load(link, []string{"FD_SECRETS_TRUSTED_DIRS=" + t.TempDir()}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "outside") {
		t.Errorf("symlinked config outside trusted dirs: %v", err)
	}
	cfg, err := Load(link, []string{"FD_SECRETS_TRUSTED_DIRS=" + vol})
	if err != nil {
		t.Fatalf("symlinked config under trusted dir: %v", err)
	}
	if cfg.Meta.Source != link {
		t.Errorf("Source = %q", cfg.Meta.Source)
	}
}

// R4-9: every spelling of the root, and a link that resolves to it, is refused
// as a trusted directory, in the config and in the environment.
func TestRound4TrustedDirsRootSpellings(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "target", "s3cret\n", 0o600)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(dir, "target"), link); err != nil {
		t.Fatal(err)
	}
	rootLink := filepath.Join(t.TempDir(), "rootlink")
	if err := os.Symlink("/", rootLink); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"/", "/.", "//", "///", "/tmp/..", "/tmp/../.", "/a/b/../..", rootLink} {
		cfg := `{"server":{"dev_mode":true},"secrets":{"session_key_file":` + quote(link) + `,"trusted_dirs":[` + quote(d) + `]}}`
		if _, err := decode(t, cfg); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("trusted_dirs %q accepted: %v", d, err)
		}
		// Defense in depth: even unvalidated, the root trusts nothing.
		if _, err := ReadSecretFileTrusted(link, []string{d}); err == nil {
			t.Errorf("ReadSecretFileTrusted trusted the root spelled %q", d)
		}
		cfgFile := writeFile(t, dir, "c.json", `{"server":{"dev_mode":true}}`, 0o600)
		cl := filepath.Join(t.TempDir(), "cfglink")
		if err := os.Symlink(cfgFile, cl); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(cl, []string{"FD_SECRETS_TRUSTED_DIRS=" + d}); err == nil {
			t.Errorf("config symlink accepted with FD_SECRETS_TRUSTED_DIRS=%q", d)
		}
	}
	// A real directory that merely contains "..": cleaned, then accepted.
	ok := filepath.Join(dir, "x", "..")
	if _, err := ReadSecretFileTrusted(link, []string{ok}); err != nil {
		t.Errorf("cleaned non-root dir refused: %v", err)
	}
}

func TestRound4IsRootPath(t *testing.T) {
	for p, want := range map[string]bool{"/": true, "/.": true, "//": true, "/tmp/..": true, "/tmp": false, "/a/b": false, "": false} {
		if got := isRootPath(p); got != want && p != "" {
			t.Errorf("isRootPath(%q) = %v, want %v", p, got, want)
		}
	}
}
