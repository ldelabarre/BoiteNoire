package agent

import (
	"strings"
	"testing"
)

func TestCommandLineMasksSecrets(t *testing.T) {
	for _, c := range [][]string{
		{"mysql", "-uroot", "-pS3CRET", "db"},
		{"/usr/bin/mysqldump", "--password=S3CRET"},
		{"app", "--api-key", "S3CRET"},
		{"env", "DB_PASSWORD=S3CRET", "app"},
		{"curl", "-u", "bob:S3CRET", "https://x"},
		{"curl", "-H", "Authorization: Bearer S3CRET", "https://x"},
		{"psql", "postgres://bob:S3CRET@db/x"},
		{"sh", "-c", "export TOKEN=S3CRET; app --password S3CRET run"},
		{"sh", "-c", `curl -d '{"password": "S3CRET"}' https://x/?token=S3CRET`},
		{"sshpass", "-p", "S3CRET", "ssh", "h"},
		{"redis-cli", "-a", "S3CRET"},
	} {
		if got := commandLine(c, false); strings.Contains(got, "S3CRET") || !strings.Contains(got, masked) {
			t.Errorf("%q -> %s", c, got)
		}
	}
}

func TestCommandLineKeepsTheRest(t *testing.T) {
	for want, c := range map[string][]string{
		"ls -la /tmp":             {"ls", "-la", "/tmp"},
		"sh -c 'echo a b'":        {"sh", "-c", "echo a b"},
		"cp -p a b":               {"cp", "-p", "a", "b"},
		"psql -h db -p 5432":      {"psql", "-h", "db", "-p", "5432"},
		"curl -u *** x":           nil,
		"passwd bob":              {"passwd", "bob"},
		"ssh -p 22 host":          {"ssh", "-p", "22", "host"},
		"curl https://h:8443/a@b": {"curl", "https://h:8443/a@b"},
	} {
		if c == nil {
			continue
		}
		if got := commandLine(c, false); got != want {
			t.Errorf("%q -> %s, attendu %s", c, got, want)
		}
	}
}
