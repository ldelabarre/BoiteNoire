package main

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureCert(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	make := func() string {
		t.Helper()
		if err := ensureCert(cert, key); err != nil {
			t.Fatal(err)
		}
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			t.Fatal(err)
		}
		fp, err := fingerprint(cert)
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	first := make()
	if make() != first {
		t.Error("a valid certificate was replaced: the agents would reject the new one")
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Errorf("key readable by others: %v", st.Mode())
	}
	for _, f := range []string{cert, key} { // power failure right after creation
		if err := os.Truncate(f, 0); err != nil {
			t.Fatal(err)
		}
		make()
	}
}
