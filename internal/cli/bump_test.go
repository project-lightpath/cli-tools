package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const miniPom = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>widget</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
`

func runBumpMavenCmd(t *testing.T, args ...string) error {
	t.Helper()
	cmd := newBumpMavenCmd()
	cmd.SetArgs(args)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	return cmd.Execute()
}

func miniRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(miniPom), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The remediation Task always passes --from, so an empty CURRENT_VERSION
// arrives as an explicitly supplied empty flag. That must fail instead of
// silently disarming the drift check.
func TestBumpMavenRejectsExplicitEmptyFrom(t *testing.T) {
	err := runBumpMavenCmd(t,
		"--repo", t.TempDir(),
		"--package", "com.example:widget",
		"--from", "",
		"--to", "2.0.0")
	if err == nil || !strings.Contains(err.Error(), "--from") {
		t.Fatalf("expected empty --from to be rejected, got %v", err)
	}
}

// Omitting --from entirely is the documented coordinates-only mode and must
// keep working.
func TestBumpMavenOmittedFromStillBumps(t *testing.T) {
	dir := miniRepo(t)
	if err := runBumpMavenCmd(t,
		"--repo", dir,
		"--package", "com.example:widget",
		"--to", "2.0.0"); err != nil {
		t.Fatalf("omitted --from should succeed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "pom.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "<version>2.0.0</version>") {
		t.Fatalf("widget was not bumped:\n%s", got)
	}
}

// An empty CURRENT_VERSION in the environment must not arm the guard either:
// env binding ignores empty values, so standalone use keeps the
// coordinates-only mode. Only a literal --from= is an error.
func TestBumpMavenEmptyEnvFromStillBumps(t *testing.T) {
	t.Setenv("CURRENT_VERSION", "")
	if err := runBumpMavenCmd(t,
		"--repo", miniRepo(t),
		"--package", "com.example:widget",
		"--to", "2.0.0"); err != nil {
		t.Fatalf("empty CURRENT_VERSION env should behave as omitted: %v", err)
	}
}
