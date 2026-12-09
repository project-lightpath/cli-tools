package gitx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// newRepo builds a repository with one commit and a file to change.
func newRepo(t *testing.T) (*Repo, string) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "init")

	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r, dir
}

func modify(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("changed "+name), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCommitReportsNothingToCommit(t *testing.T) {
	r, _ := newRepo(t)
	committed, err := r.Commit("empty")
	if err != nil {
		t.Fatalf("commit with clean tree: %v", err)
	}
	if committed {
		t.Error("clean tree reported a commit")
	}
}

func TestStageAndCommit(t *testing.T) {
	r, dir := newRepo(t)
	modify(t, dir, "pom.xml")

	if err := r.Stage(nil); err != nil {
		t.Fatalf("stage: %v", err)
	}
	committed, err := r.Commit("bump")
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if !committed {
		t.Fatal("staged change not committed")
	}

	// A second commit of the same tree must be a clean no-op.
	committed, err = r.Commit("again")
	if err != nil || committed {
		t.Errorf("re-commit: committed=%v err=%v", committed, err)
	}
}

func TestStageSpecificFiles(t *testing.T) {
	r, dir := newRepo(t)
	modify(t, dir, "pom.xml")
	modify(t, dir, "unrelated.txt")

	if err := r.Stage([]string{"pom.xml"}); err != nil {
		t.Fatalf("stage: %v", err)
	}
	committed, err := r.Commit("only pom")
	if err != nil || !committed {
		t.Fatalf("commit: committed=%v err=%v", committed, err)
	}
	status, err := r.Run("status", "--porcelain")
	if err != nil {
		t.Fatal(err)
	}
	if status != "?? unrelated.txt" {
		t.Errorf("unrelated.txt should be the only remaining change, status = %q", status)
	}
}

func TestCheckoutBranchCreatesAndReuses(t *testing.T) {
	r, dir := newRepo(t)

	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatalf("create branch: %v", err)
	}
	if b, _ := r.CurrentBranch(); b != "remediation/cve-1" {
		t.Errorf("on branch %q", b)
	}

	// Move main ahead so a *resetting* checkout would lose the new commit;
	// the code must reuse the existing branch instead.
	modify(t, dir, "pom.xml")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("on branch"); err != nil {
		t.Fatal(err)
	}
	if err := r.CheckoutBranch("main"); err != nil {
		t.Fatal(err)
	}
	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatalf("reuse branch: %v", err)
	}
	log, err := r.Run("log", "--oneline", "-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log, "on branch") {
		t.Errorf("branch was reset or lost its commit; log = %q", log)
	}
}

func TestPushToFileRemote(t *testing.T) {
	r, dir := newRepo(t)

	// A bare "remote" is a plain directory; pushing to it exercises the
	// refspec plumbing without any network or credentials.
	remote := t.TempDir()
	if _, err := r.Run("init", "--bare", remote); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("remote", "add", "origin", remote); err != nil {
		t.Fatal(err)
	}

	modify(t, dir, "pom.xml")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("bump"); err != nil {
		t.Fatal(err)
	}

	if err := r.Push("origin", "main", ""); err != nil {
		t.Fatalf("push: %v", err)
	}
	rev, err := r.Run("rev-parse", "main")
	if err != nil {
		t.Fatal(err)
	}
	pushed, err := r.Run("--git-dir", remote, "rev-parse", "refs/heads/main")
	if err != nil {
		t.Fatalf("reading bare remote: %v", err)
	}
	if rev != pushed {
		t.Errorf("remote head %s != local %s", pushed, rev)
	}
}
