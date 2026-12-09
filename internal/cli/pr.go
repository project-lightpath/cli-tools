package cli

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/project-lightpath/cli-tools/internal/forge"
	"github.com/project-lightpath/cli-tools/internal/gitx"
	"github.com/project-lightpath/cli-tools/internal/tekton"
)

// prOpts carries the flag surface of `tssc pr create`.
type prOpts struct {
	repo     string
	cve      string
	ticket   string
	pkg      string
	version  string
	files    []string
	branch   string
	base     string
	title    string
	body     string
	remote   string
	forge    string
	apiURL   string
	slug     string
	token    string
	dryRun   bool
	asJSON   bool
	forceNew bool
}

func newPRCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pr",
		Short: "Open pull requests carrying remediation changes",
	}
	cmd.AddCommand(newPRCreateCmd())
	return cmd
}

func newPRCreateCmd() *cobra.Command {
	var o prOpts

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Commit remediation changes to a branch and open a pull request",
		Long: `Commit the updated dependency manifest (and generated test files,
when present) to a dedicated branch and open a single pull request linked to
the CVE issue.

The branch name is derived deterministically from the CVE and package, so a
re-run of the remediation pipeline lands on the same branch and the same pull
request instead of piling up duplicates: when an open PR for the branch
already exists it is updated in place and the command exits cleanly.

Runs after ` + "`tssc bump maven`" + ` in the Step 2 remediation pipeline. The
forge (GitHub today) is behind a small interface so another one can be added
without changing this command.`,
		Args: cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return bindEnv(cmd, map[string]string{
				"repo":    "REPO_PATH",
				"cve":     "CVE_ID",
				"ticket":  "TICKET_ID",
				"package": "PACKAGE",
				"version": "FIXED_VERSION",
				"token":   "FORGE_TOKEN",
			})
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPRCreate(cmd, &o)
		},
	}

	f := cmd.Flags()
	f.StringVar(&o.repo, "repo", ".", "path to the repository checkout")
	f.StringVar(&o.cve, "cve", "", "CVE identifier this remediation addresses (e.g. CVE-2026-1234)")
	f.StringVar(&o.ticket, "ticket", "", "issue or ticket identifier to reference in the pull request")
	f.StringVar(&o.pkg, "package", "", "package coordinate being remediated (e.g. groupId:artifactId)")
	f.StringVar(&o.version, "version", "", "version the package is being updated to")
	f.StringArrayVar(&o.files, "file", nil,
		"file to commit, relative to the repository root (repeatable; default: every change in the working tree)")
	f.StringVar(&o.branch, "branch", "", "branch name (default: derived from --cve and --package)")
	f.StringVar(&o.base, "base", "", "branch to target with the pull request (default: the remote's default branch)")
	f.StringVar(&o.title, "title", "", "pull request title (default: derived from --cve and --package)")
	f.StringVar(&o.body, "body", "", "extra markdown appended to the pull request body")
	f.StringVar(&o.remote, "remote", "origin", "git remote to push the branch to")
	f.StringVar(&o.forge, "forge", "github", "git forge hosting the repository (github, gitlab)")
	f.StringVar(&o.apiURL, "api-url", "", "forge API base URL (default: the forge's public API)")
	f.StringVar(&o.slug, "slug", "", "repository path on the forge as owner/repo (default: parsed from the git remote)")
	f.StringVar(&o.token, "token", "", "forge API token (env FORGE_TOKEN)")
	f.BoolVar(&o.dryRun, "dry-run", false, "do everything except push and open the pull request")
	f.BoolVar(&o.asJSON, "json", false, "emit the result as JSON")
	f.BoolVar(&o.forceNew, "force-new", false,
		"open a new pull request even when one is already open for the branch (default: update the existing one)")

	return cmd
}

// prResult is the machine-readable form of a run.
type prResult struct {
	Branch    string `json:"branch"`
	Committed bool   `json:"committed"`
	Pushed    bool   `json:"pushed"`
	Action    string `json:"action"` // "created", "updated", "unchanged", "dry-run"
	PRNumber  int    `json:"pr_number"`
	PRURL     string `json:"pr_url"`
}

func runPRCreate(cmd *cobra.Command, o *prOpts) error {
	if o.cve == "" && o.branch == "" {
		return fmt.Errorf("either --cve or --branch is required: the branch name must identify the remediation")
	}

	repo, err := gitx.Open(o.repo)
	if err != nil {
		return err
	}

	branch := o.branch
	if branch == "" {
		branch = remediationBranch(o.cve, o.pkg)
	}
	if err := validateBranch(branch); err != nil {
		return err
	}

	slug, remoteURL, err := resolveSlug(o, repo)
	if err != nil {
		return err
	}

	base := o.base
	if base == "" {
		// The remote's own HEAD is the authority; the checked-out branch is
		// the fallback, since the pipeline cloned and bumped on the default
		// branch. An empty remote (nothing pushed yet) advertises no HEAD at
		// all, which is exactly the case where the fallback applies.
		var probeErr error
		base, probeErr = remoteDefaultBranch(repo, o.remote, pushHeader(o, remoteURL))
		if probeErr != nil {
			if base, err = repo.CurrentBranch(); err != nil {
				return fmt.Errorf("%w (and no branch is checked out)", probeErr)
			}
		}
	}

	// Branch, commit, push. The commit message and PR description are built
	// from the same identity fields so a reviewer sees one story in both.
	title := o.title
	if title == "" {
		title = defaultTitle(o)
	}
	commitMsg := title
	if o.ticket != "" {
		commitMsg = fmt.Sprintf("%s\n\nRefs %s.", commitMsg, o.ticket)
	}

	if err := repo.CheckoutBranch(branch); err != nil {
		return fmt.Errorf("preparing branch %s: %w", branch, err)
	}
	committed, err := commitChanges(repo, o.files, commitMsg)
	if err != nil {
		return err
	}

	res := prResult{Branch: branch, Committed: committed}

	if o.dryRun {
		res.Action = "dry-run"
		return reportPR(cmd, o, res)
	}

	if err := repo.Push(o.remote, branch, pushHeader(o, remoteURL)); err != nil {
		return fmt.Errorf("pushing %s to %s: %w", branch, o.remote, err)
	}
	res.Pushed = true

	f, err := newForge(o, slug)
	if err != nil {
		return err
	}
	ctx := cmd.Context()

	existing, err := f.FindOpenPR(ctx, branch)
	if err != nil && err != forge.ErrNoOpenPR {
		return fmt.Errorf("looking for an existing pull request on branch %s: %w", branch, err)
	}

	body := defaultBody(o, remoteURL)

	switch {
	case existing != nil && !o.forceNew:
		// Idempotency: the open PR for this branch is the remediation PR.
		// Refresh its description so it reflects this run's context, and
		// report the existing PR rather than opening a duplicate.
		pr, err := f.UpdatePR(ctx, existing.Number, title, body)
		if err != nil {
			return fmt.Errorf("updating pull request #%d: %w", existing.Number, err)
		}
		res.Action = "updated"
		res.PRNumber, res.PRURL = pr.Number, pr.URL
	case existing != nil && o.forceNew:
		return fmt.Errorf("pull request #%d is already open for branch %s; refusing to open a duplicate (drop --force-new to update it)",
			existing.Number, branch)
	default:
		pr, err := f.CreatePR(ctx, forge.CreateRequest{Title: title, Body: body, Head: branch, Base: base})
		if err != nil {
			return fmt.Errorf("opening pull request for branch %s: %w", branch, err)
		}
		res.Action = "created"
		res.PRNumber, res.PRURL = pr.Number, pr.URL
	}

	// The PR URL and number are pipeline outputs: downstream tasks comment
	// them on the issue and wait on the merge.
	results := tekton.NewResults(persistentResultsDir(cmd))
	if err := results.WriteAll(map[string]string{
		"pr-url":    res.PRURL,
		"pr-number": fmt.Sprintf("%d", res.PRNumber),
	}); err != nil {
		return err
	}
	return reportPR(cmd, o, res)
}

// commitChanges stages the given files (or everything, when none were named)
// and commits them. Nothing staged is a clean re-run, not an error.
func commitChanges(repo *gitx.Repo, files []string, message string) (bool, error) {
	if err := repo.Stage(files); err != nil {
		return false, fmt.Errorf("staging changes: %w", err)
	}
	committed, err := repo.Commit(message)
	if err != nil {
		return false, err
	}
	return committed, nil
}

// remediationBranch derives the deterministic branch name from the CVE and
// package. Same inputs, same branch: that is what makes the whole flow
// idempotent.
func remediationBranch(cve, pkg string) string {
	name := cve
	if pkg != "" {
		if cve != "" {
			name += "-"
		}
		name += pkg
	}
	return "remediation/" + sanitizeRef(name)
}

// sanitizeRef reduces s to characters git refs allow. Colons are the one that
// always appears (groupId:artifactId) and is never allowed; slashes stay,
// since a branch path is fine, but no segment may be empty or end in ".git".
var refBadChars = regexp.MustCompile(`[^A-Za-z0-9._/-]+`)

func sanitizeRef(s string) string {
	s = strings.ToLower(refBadChars.ReplaceAllString(s, "-"))
	s = regexp.MustCompile(`-+`).ReplaceAllString(s, "-")
	s = strings.Trim(s, "-./")
	if s == "" {
		return "change"
	}
	return s
}

func validateBranch(branch string) error {
	if strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, ".lock") ||
		strings.Contains(branch, "..") || strings.Contains(branch, "//") ||
		strings.HasSuffix(branch, ".") || strings.Contains(branch, "@{") ||
		strings.Contains(branch, " ") {
		return fmt.Errorf("branch name %q is not a valid git ref", branch)
	}
	return nil
}

// resolveSlug determines the owner/repo identifier the forge API needs. An
// explicit --slug wins; otherwise it is parsed out of the git remote URL.
func resolveSlug(o *prOpts, repo *gitx.Repo) (slug, remoteURL string, err error) {
	remoteURL, err = repo.RemoteURL(o.remote)
	if err != nil {
		return "", "", fmt.Errorf("reading remote %q: %w", o.remote, err)
	}
	if o.slug != "" {
		return o.slug, remoteURL, nil
	}
	slug, err = slugFromRemote(remoteURL)
	if err != nil {
		return "", "", fmt.Errorf("--slug is required: %w", err)
	}
	return slug, remoteURL, nil
}

// slugFromRemote extracts "owner/repo" from an HTTPS or SSH git remote URL.
// Local paths (plain or file://) are rejected: they name no forge repository,
// and silently deriving "tmp/repo-123" from a temp dir would send the PR to a
// place nobody can see.
func slugFromRemote(url string) (string, error) {
	s := url
	switch {
	case strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		i := strings.Index(s, "://")
		s = s[i+3:]
		// Drop host, keep path.
		if j := strings.Index(s, "/"); j >= 0 {
			s = s[j+1:]
		} else {
			return "", fmt.Errorf("cannot derive owner/repo from remote URL %q", url)
		}
	case strings.HasPrefix(s, "file://"):
		return "", fmt.Errorf("remote URL %q names no forge", url)
	case strings.Contains(s, ":"): // git@host:owner/repo.git
		i := strings.Index(s, ":")
		s = s[i+1:]
	default:
		return "", fmt.Errorf("remote URL %q names no forge (expected https://host/owner/repo or host:owner/repo)", url)
	}
	s = strings.TrimSuffix(s, ".git")
	s = strings.Trim(s, "/")
	parts := strings.Split(s, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("cannot derive owner/repo from remote URL %q", url)
	}
	return s, nil
}

// remoteDefaultBranch asks the remote what its HEAD branch is, so the PR
// targets main or master or whatever the project actually uses, without a
// flag. authHeader authenticates the query exactly like a push would.
func remoteDefaultBranch(repo *gitx.Repo, remote, authHeader string) (string, error) {
	args := []string{"ls-remote", "--symref", remote, "HEAD"}
	var out string
	var err error
	if authHeader != "" {
		out, err = repo.RunWithToken(args, authHeader, authHeader)
	} else {
		out, err = repo.Run(args...)
	}
	if err != nil {
		return "", fmt.Errorf("determining default branch of remote %q: %w", remote, err)
	}
	for _, line := range strings.Split(out, "\n") {
		// ref: refs/heads/main	HEAD
		if ref, ok := strings.CutPrefix(strings.TrimSpace(line), "ref: "); ok {
			branch, _, ok2 := strings.Cut(ref, "\t")
			if ok2 {
				return strings.TrimPrefix(branch, "refs/heads/"), nil
			}
		}
	}
	return "", fmt.Errorf("remote %q did not report its default branch", remote)
}

// pushHeader returns the Authorization header git should authenticate the
// HTTPS push with, in the encoding the selected forge expects. Empty means
// push as the environment's user (file:// and ssh:// remotes, or no token).
func pushHeader(o *prOpts, remoteURL string) string {
	if o.token == "" || !strings.HasPrefix(remoteURL, "https://") {
		return ""
	}
	return gitx.BasicAuthHeader(gitUser(o.forge), o.token)
}

// gitUser is the basic-auth username each forge's git-over-HTTPS endpoint
// expects in front of the token.
func gitUser(forgeName string) string {
	if forgeName == "gitlab" {
		return "oauth2"
	}
	return "x-access-token"
}

// newForge builds the forge client from the --forge selection. Adding a
// forge means adding a case here and an implementation of forge.Forge; the
// command logic above does not change.
func newForge(o *prOpts, slug string) (forge.Forge, error) {
	switch o.forge {
	case "github":
		return forge.NewGitHub(o.apiURL, o.token, slug), nil
	case "gitlab":
		return forge.NewGitLab(o.apiURL, o.token, slug), nil
	default:
		return nil, fmt.Errorf("unknown forge %q (supported: github, gitlab)", o.forge)
	}
}

func defaultTitle(o *prOpts) string {
	switch {
	case o.cve != "" && o.pkg != "":
		return fmt.Sprintf("Remediate %s: bump %s", o.cve, o.pkg)
	case o.cve != "":
		return fmt.Sprintf("Remediate %s", o.cve)
	default:
		return "Automated remediation"
	}
}

// defaultBody assembles the PR description: the CVE, the package move, the
// ticket reference, and what a reviewer needs to check. Everything optional
// degrades cleanly so the body never contains empty filler lines.
func defaultBody(o *prOpts, _ string) string {
	var b strings.Builder
	b.WriteString("Automated remediation opened by the TSSC pipeline.\n\n")
	if o.cve != "" {
		fmt.Fprintf(&b, "**CVE:** %s\n", o.cve)
	}
	if o.pkg != "" {
		fmt.Fprintf(&b, "**Package:** %s", o.pkg)
		if o.version != "" {
			fmt.Fprintf(&b, " → %s", o.version)
		}
		b.WriteString("\n")
	}
	if o.ticket != "" {
		fmt.Fprintf(&b, "**Issue:** %s\n", o.ticket)
	}
	b.WriteString("\nGenerated tests are included when the test generator produced them. ")
	b.WriteString("A human reviewer merges; nothing auto-merges.\n")
	if o.body != "" {
		b.WriteString("\n---\n\n" + o.body + "\n")
	}
	return b.String()
}

func reportPR(cmd *cobra.Command, o *prOpts, res prResult) error {
	out := cmd.OutOrStdout()
	if o.asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	// Collect the first write error rather than ignoring every one, the same
	// deal as bump's report: a report that silently vanished because stdout
	// was a closed pipe must not look like a successful run.
	var writeErr error
	line := func(format string, args ...any) {
		if writeErr != nil {
			return
		}
		_, writeErr = fmt.Fprintf(out, format, args...)
	}

	line("branch: %s (committed: %t)\n", res.Branch, res.Committed)
	if res.Action == "dry-run" {
		line("dry-run: branch prepared, no push and no pull request\n")
		return writeErr
	}
	line("pull request %s: #%d\n%s\n", res.Action, res.PRNumber, res.PRURL)
	return writeErr
}

// persistentResultsDir reads the --results-dir persistent flag.
func persistentResultsDir(cmd *cobra.Command) string {
	v, err := cmd.Flags().GetString("results-dir")
	if err != nil {
		return ""
	}
	return v
}
