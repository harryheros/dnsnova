package docs

import (
	"os"
	"strings"
	"testing"
)

// The installed service's sandbox makes the system read-only; the control
// socket (admin.unix_socket) needs a directory it may write to, and the
// example points there.
func TestServiceCanCreateControlSocket(t *testing.T) {
	unit, err := os.ReadFile("../deploy/dnsnova.service")
	if err != nil {
		t.Fatal(err)
	}
	u := string(unit)
	if strings.Contains(u, "ProtectSystem=strict") && !strings.Contains(u, "RuntimeDirectory=dnsnova") {
		t.Error("dnsnova.service makes /run read-only and gives no runtime directory for the control socket")
	}
	if !strings.Contains(u, "RuntimeDirectoryMode=0750") {
		t.Error("the runtime directory must be closed to users outside the dnsnova group")
	}
	ex, err := os.ReadFile("../dnsnova.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ex), "/run/dnsnova/control.sock") {
		t.Error("the example does not say where the installed service can put the control socket")
	}
}
