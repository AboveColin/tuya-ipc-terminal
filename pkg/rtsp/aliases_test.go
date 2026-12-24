package rtsp

import "testing"

func TestPathAliases(t *testing.T) {
	server := NewRTSPServer(0, nil)
	server.SetPathAliases("/philips-pet-new", " /philips-pet-old1, /philips-pet-old2,,/,no-slash")

	for path, want := range map[string]string{
		"/philips-pet-old1":  "/philips-pet-new",
		"/philips-pet-old2":  "/philips-pet-new",
		"/philips-pet-new":   "/philips-pet-new",
		"/philips-pet-other": "/philips-pet-other",
		"/":                  "/",
		"no-slash":           "no-slash",
	} {
		if got := server.resolvePathAlias(path); got != want {
			t.Errorf("resolvePathAlias(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestWithoutAliasesEveryPathIsItself(t *testing.T) {
	server := NewRTSPServer(0, nil)
	if got := server.resolvePathAlias("/philips-pet-old"); got != "/philips-pet-old" {
		t.Errorf("got %q", got)
	}
}
