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
		t.Error("un certificat valable a été remplacé : les agents le refuseraient")
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Errorf("clé lisible par d'autres : %v", st.Mode())
	}
	for _, f := range []string{cert, key} { // coupure juste après la création
		if err := os.Truncate(f, 0); err != nil {
			t.Fatal(err)
		}
		make()
	}
}
