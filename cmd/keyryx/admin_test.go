package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTheAdminCommandRefusesWhatItCannotSend(t *testing.T) {
	t.Setenv("KEYRYX_DATA", "/tmp/kx-none")
	for name, args := range map[string][]string{
		"nothing":            {"admin"},
		"an unknown verb":    {"admin", "delete", "wardryx-approval"},
		"no name":            {"admin", "rotate"},
		"two names":          {"admin", "rotate", "a", "b"},
		"a path in the name": {"admin", "rotate", "../keys"},
		"a query in the kid": {"admin", "revoke", "abc?x=1"},
		"a slash in the kid": {"admin", "revoke", "a/b"},
		"an empty name":      {"admin", "rotate", ""},
		"a dot segment":      {"admin", "revoke", ".."},
		"a leading dot":      {"admin", "rotate", ".hidden"},
	} {
		if code, out, _ := call(args...); code != exitRefused || out != "" {
			t.Errorf("%s: exit %d, stdout %q", name, code, out)
		}
	}
	// The one colon custody mints is the ML-DSA kid's, in revoke, in that
	// shape alone; a key name never has one.
	sum := strings.Repeat("a", 43)
	for name, args := range map[string][]string{
		"an ML-DSA kid as a key name": {"admin", "rotate", "mldsa65:" + sum},
		"a colon in a name":           {"admin", "rotate", "a:b"},
		"a colon elsewhere":           {"admin", "revoke", "a:b"},
		"another prefix":              {"admin", "revoke", "mldsa44:" + sum},
		"the prefix in capitals":      {"admin", "revoke", "MLDSA65:" + sum},
		"no prefix before the colon":  {"admin", "revoke", ":" + sum},
		"the prefix twice":            {"admin", "revoke", "mldsa65:mldsa65:" + sum},
		"a short ML-DSA kid":          {"admin", "revoke", "mldsa65:" + sum[1:]},
		"a long ML-DSA kid":           {"admin", "revoke", "mldsa65:" + sum + "a"},
		"a second colon":              {"admin", "revoke", "mldsa65:" + sum[1:] + ":"},
		"a slash after the prefix":    {"admin", "revoke", "mldsa65:" + sum[1:] + "/"},
		"a dot after the prefix":      {"admin", "revoke", "mldsa65:." + sum[1:]},
		"a query after the prefix":    {"admin", "revoke", "mldsa65:" + sum[1:] + "?"},
		"a space after the prefix":    {"admin", "revoke", "mldsa65:" + sum[1:] + " "},
		"a newline after the kid":     {"admin", "revoke", "mldsa65:" + sum + "\n"},
		"a NUL after the kid":         {"admin", "revoke", "mldsa65:" + sum + "\x00"},
		"a path after the kid":        {"admin", "revoke", "mldsa65:" + sum + "/../x"},
	} {
		if code, out, _ := call(args...); code != exitRefused || out != "" {
			t.Errorf("%s: exit %d, stdout %q", name, code, out)
		}
	}
	t.Setenv("KEYRYX_DATA", "")
	if code, _, errOut := call("admin", "rotate", "wardryx-approval"); code != exitRefused || !strings.Contains(errOut, "KEYRYX_DATA") {
		t.Errorf("no data directory: exit %d, %q", code, errOut)
	}
	dir := shortDir(t)
	t.Setenv("KEYRYX_DATA", dir)
	if code, _, errOut := call("admin", "rotate", "wardryx-approval"); code != 1 || !strings.Contains(errOut, "admin.sock") {
		t.Errorf("no custody on the socket: exit %d, %q", code, errOut)
	}
}

// The command sends exactly the route it names to the socket in the data
// directory, prints the answer on success, and only the status on a refusal.
func TestTheAdminCommandAsksCustodyOnTheSocketInItsDataDirectory(t *testing.T) {
	dir := shortDir(t)
	t.Setenv("KEYRYX_DATA", dir)
	l, err := net.Listen("unix", filepath.Join(dir, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		if strings.Contains(r.URL.Path, "refuse-me") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"Forbidden","secret_reason":"admin_peer_refused"}`)
			return
		}
		_, _ = io.WriteString(w, `{"kid":"new"}`)
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Shutdown(context.Background())

	if code, out, _ := call("admin", "rotate", "keyryx.delegation-root"); code != 0 || out != `{"kid":"new"}` {
		t.Fatalf("rotate: exit %d, %q", code, out)
	}
	if code, _, _ := call("admin", "revoke", "FXG0i91Nag8j0ITnQFhO8mLmW8ijBkZvamjNsS9g1dE"); code != 0 {
		t.Fatalf("revoke: exit %d", code)
	}
	// A thumbprint is base64url: it may begin with either of its two marks.
	for _, kid := range []string{"_SVJp3yq5b6IfvEZBX_Tnm8C4XUKPW9jHkrpKpgaOa4", "-Z9yQ3n0cEaKJpG3S5Yl0nA2iN0b7pV4wZ1kXc6u8Ts"} {
		if code, _, errOut := call("admin", "revoke", kid); code != 0 {
			t.Fatalf("revoke %s: exit %d, %q", kid, code, errOut)
		}
	}
	// An ML-DSA kid is that thumbprint behind its algorithm's prefix.
	ml := "mldsa65:_SVJp3yq5b6IfvEZBX_Tnm8C4XUKPW9jHkrpKpgaOa4"
	if code, _, errOut := call("admin", "revoke", ml); code != 0 {
		t.Fatalf("revoke %s: exit %d, %q", ml, code, errOut)
	}
	code, out, errOut := call("admin", "revoke", "refuse-me")
	if code != 1 || out != "" || !strings.Contains(errOut, "403") || strings.Contains(errOut, "admin_peer") {
		t.Fatalf("a refusal: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	want := []string{"POST /v1/keys/keyryx.delegation-root/rotate", "POST /v1/kids/FXG0i91Nag8j0ITnQFhO8mLmW8ijBkZvamjNsS9g1dE/revoke",
		"POST /v1/kids/_SVJp3yq5b6IfvEZBX_Tnm8C4XUKPW9jHkrpKpgaOa4/revoke", "POST /v1/kids/-Z9yQ3n0cEaKJpG3S5Yl0nA2iN0b7pV4wZ1kXc6u8Ts/revoke",
		"POST /v1/kids/mldsa65:_SVJp3yq5b6IfvEZBX_Tnm8C4XUKPW9jHkrpKpgaOa4/revoke",
		"POST /v1/kids/refuse-me/revoke"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("custody was asked %v, want %v", got, want)
	}
}

const mldsaPolicy = `{"version":1,"keys":[{"name":"record-root","alg":"ML-DSA-65"}],
 "consumers":[{"name":"wardryx","auth":{"socket":"wardryx"},"grants":{"record-root":["sign"]}}]}`

// An ML-DSA key custody holds is revoked by its own kid, colon and all, with
// the command, on custody's admin socket. Served on Linux, where the kernel
// reports the peer's uid; elsewhere the command still sends it and custody
// refuses the peer.
func TestAnMLDSAKeyIsRevokedByItsKidOnARunningCustody(t *testing.T) {
	p := custodyEnv(t)
	t.Setenv("KEYRYX_POLICY", writeMode(t, filepath.Join(shortDir(t), "policy.json"), mldsaPolicy, 0o400))
	stop := startRole(t, "custody", "http://"+p.addr+"/healthz")
	defer stop()

	// keys is the state of every kid custody holds under the name.
	keys := func() map[string]string {
		t.Helper()
		resp, err := plainClient.Get("http://" + p.addr + "/v1/keys")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var inv struct {
			Keys []struct{ Name, Kid, State string } `json:"keys"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&inv); err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, k := range inv.Keys {
			if k.Name == "record-root" {
				m[k.Kid] = k.State
			}
		}
		return m
	}
	var kid string
	for k, state := range keys() {
		if state == "active" {
			kid = k
		}
	}
	if !strings.HasPrefix(kid, "mldsa65:") {
		t.Fatalf("custody's ML-DSA key: %v", keys())
	}

	if runtime.GOOS != "linux" {
		if code, out, errOut := call("admin", "revoke", kid); code != 1 || out != "" || !strings.Contains(errOut, "403") {
			t.Fatalf("revoke %s without peer credentials: exit %d, %q %q", kid, code, out, errOut)
		}
		return
	}
	// A key made through the admin socket, then the active one: each is
	// revoked by the kid custody names it with.
	code, out, errOut := call("admin", "rotate", "record-root")
	var made struct{ Kid string }
	if code != 0 || json.Unmarshal([]byte(out), &made) != nil || !strings.HasPrefix(made.Kid, "mldsa65:") {
		t.Fatalf("rotate: exit %d, %q %q", code, out, errOut)
	}
	for _, k := range []string{made.Kid, kid} {
		if code, out, errOut := call("admin", "revoke", k); code != 0 || !strings.Contains(out, k) {
			t.Fatalf("revoke %s: exit %d, %q %q", k, code, out, errOut)
		}
		if state := keys()[k]; state != "revoked" {
			t.Fatalf("%s is %q after its revocation", k, state)
		}
		resp, err := plainClient.Get("http://" + p.addr + "/v1/jwks/record-root")
		if err != nil {
			t.Fatal(err)
		}
		set, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || strings.Contains(string(set), k) {
			t.Fatalf("the key set after revoking %s: %d %s", k, resp.StatusCode, set)
		}
	}
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "kx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}
