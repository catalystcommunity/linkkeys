package regularrp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestBindingInteropWithRustls runs the channel binding and one request
// against the rustls interop server of linkkeys-rpc-client. It runs only
// when LINKKEYS_BINDING_INTEROP_SERVER names the built server binary:
//
//	cargo build -p linkkeys-rpc-client --example binding_interop_server
//	LINKKEYS_BINDING_INTEROP_SERVER=$PWD/target/debug/examples/binding_interop_server \
//	  go test -run TestBindingInteropWithRustls -v .
func TestBindingInteropWithRustls(t *testing.T) {
	bin := os.Getenv("LINKKEYS_BINDING_INTEROP_SERVER")
	if bin == "" {
		t.Skip("LINKKEYS_BINDING_INTEROP_SERVER is not set")
	}
	cases := []struct {
		name  string
		arg   string
		suite uint16
	}{
		{"default", "", tls.TLS_AES_128_GCM_SHA256},
		{"aes256", "aes256", tls.TLS_AES_256_GCM_SHA384},
		{"aes128", "aes128", tls.TLS_AES_128_GCM_SHA256},
		{"chacha", "chacha", tls.TLS_CHACHA20_POLY1305_SHA256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var args []string
			if tc.arg != "" {
				args = append(args, tc.arg)
			}
			cmd := exec.Command(bin, args...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Logf("server stderr:\n%s", stderr.String())
			}()
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil {
				t.Fatalf("read READY line: %v", err)
			}
			var port int
			var domain, fp string
			if _, err := fmt.Sscanf(strings.TrimSpace(line), "READY port=%d domain=%s fingerprint=%s", &port, &domain, &fp); err != nil {
				t.Fatalf("parse READY line %q: %v", line, err)
			}
			tr, err := NewPinnedRpcTransport(PinnedRpcTransportOptions{
				TCPAddress:   fmt.Sprintf("127.0.0.1:%d", port),
				Fingerprints: []string{fp},
				Domain:       domain,
				APIKey:       "interop-key",
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			// Read what the Go client negotiated, with the same TLS config.
			conn, err := tr.dialTLS(ctx)
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			state := conn.ConnectionState()
			_ = conn.Close()
			if state.CurveID != tls.X25519MLKEM768 {
				t.Errorf("group = %v, want X25519MLKEM768", state.CurveID)
			}
			if tc.arg != "" && state.CipherSuite != tc.suite {
				t.Errorf("suite = %s, want %s", tls.CipherSuiteName(state.CipherSuite), tls.CipherSuiteName(tc.suite))
			}
			t.Logf("negotiated: version=%s suite=%s group=%v",
				tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), state.CurveID)

			payload := []byte("interop payload")
			got, err := tr.Call(ctx, "Interop", "echo", payload)
			if err != nil {
				t.Fatalf("bind + call: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
		})
	}
}
