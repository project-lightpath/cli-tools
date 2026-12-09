// Package gitx runs git against a local checkout for the PR-creation
// subcommand: branch, stage, commit, push.
//
// Everything is plain `git` via os/exec — no library — because the checkout
// is already a git repository the pipeline cloned, and every operation here
// is one git invocation. The one piece of policy is authentication: a token
// is passed through git's environment-variable configuration
// (GIT_CONFIG_COUNT), never on the command line, so it never appears in a
// process listing or in an error message quoting the command.
package gitx

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Repo is a git checkout.
type Repo struct {
	dir string
}

// Open verifies dir is inside a git repository and returns a handle to it.
func Open(dir string) (*Repo, error) {
	r := &Repo{dir: dir}
	if _, err := r.Run("rev-parse", "--git-dir"); err != nil {
		return nil, fmt.Errorf("%s is not a git repository: %w", dir, err)
	}
	return r, nil
}

// Run executes git with args in the repository and returns trimmed stdout.
func (r *Repo) Run(args ...string) (string, error) {
	return r.run(args, nil)
}

// RunWithToken executes git with an Authorization header configured out-of-band
// for the push, so HTTPS pushes authenticate with the same forge token the
// API calls use. The header value is passed via git's env-var configuration
// and is redacted from any error output.
func (r *Repo) RunWithToken(args []string, token, header string) (string, error) {
	out, err := r.run(args, func(cmd *exec.Cmd) {
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.https://.extraHeader",
			"GIT_CONFIG_VALUE_0="+header,
		)
	})
	if err != nil {
		return out, fmt.Errorf("%s", redact(err.Error(), token))
	}
	return out, nil
}

func (r *Repo) run(args []string, setup func(*exec.Cmd)) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	if setup != nil {
		setup(cmd)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return strings.TrimSpace(string(out)), nil
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "***")
}

// CurrentBranch returns the checked-out branch name ("HEAD" when detached).
func (r *Repo) CurrentBranch() (string, error) {
	return r.Run("rev-parse", "--abbrev-ref", "HEAD")
}

// CheckoutBranch switches to branch, creating it from the current HEAD when
// it does not exist yet. Creation never resets: an existing branch is used
// as-is, so a re-run lands on the commits the previous run pushed.
func (r *Repo) CheckoutBranch(name string) error {
	if _, err := r.Run("rev-parse", "--verify", "--quiet", "refs/heads/"+name); err == nil {
		_, err := r.Run("checkout", name)
		return err
	}
	_, err := r.Run("checkout", "-b", name)
	return err
}

// Stage records paths (relative to the repo root) in the index. Empty paths
// means "stage every change in the working tree" — the manifest bump and any
// generated tests, without the caller having to enumerate them.
func (r *Repo) Stage(paths []string) error {
	args := append([]string{"add", "--"}, paths...)
	if len(paths) == 0 {
		args = []string{"add", "-A"}
	}
	_, err := r.Run(args...)
	return err
}

// Commit commits the staged index. It reports whether a commit was made;
// nothing to commit is not an error, it is a re-run.
func (r *Repo) Commit(message string) (bool, error) {
	// The pipeline runs without a configured identity; give git a
	// deterministic one rather than depending on the checkout's config.
	args := []string{
		"-c", "user.name=tssc-remediation",
		"-c", "user.email=tssc-remediation@localhost",
		"commit", "-m", message,
	}
	_, err := r.Run(args...)
	if err == nil {
		return true, nil
	}
	// "Nothing to commit" is the one commit failure that is fine. Verify it
	// against the index rather than string-matching git's output: a clean
	// index is proof, the message text is a locale-dependent convenience.
	// git diff --cached --quiet exits 0 exactly when nothing is staged.
	if _, diffErr := r.Run("diff", "--cached", "--quiet"); diffErr == nil {
		return false, nil
	}
	// Something was staged and the commit still failed: a hook rejection, an
	// index lock, a bad identity. Report the commit's error, not the diff's.
	return false, err
}

// RemoteURL returns the fetch URL of the named remote.
func (r *Repo) RemoteURL(name string) (string, error) {
	return r.Run("remote", "get-url", name)
}

// Push pushes the local branch to the same name on the remote. authHeader is
// the Authorization header value git should use over HTTPS (see
// BasicAuthHeader); empty means authenticate as the environment's user, which
// is right for file:// and ssh:// remotes.
func (r *Repo) Push(remote, branch, authHeader string) error {
	refspec := fmt.Sprintf("refs/heads/%s:refs/heads/%s", branch, branch)
	args := []string{"push", remote, refspec}
	var err error
	if authHeader != "" {
		_, err = r.RunWithToken(args, authHeader, authHeader)
	} else {
		_, err = r.Run(args...)
	}
	return err
}

// BasicAuthHeader is the Authorization header value git uses to push over
// HTTPS with a forge token: the token carried as the password of a
// placeholder user that each forge specifies. GitHub wants
// "x-access-token", GitLab "oauth2"; the password is the token either way.
func BasicAuthHeader(user, token string) string {
	return "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
}
