package admin

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The browser loads the scripts as ES modules: a syntax error there leaves
// the interface at "Loading…". Checked as modules, not as plain scripts.
func TestUIScriptsParseAsModules(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	for _, name := range []string{"app.js", "guides.js", "status.js", "theme.js"} {
		src, err := os.ReadFile(filepath.Join("ui", name))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), name+".mjs")
		if err := os.WriteFile(p, src, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", p).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}
