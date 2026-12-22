package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"boitenoire/internal/proto"
)

// sender sends the batches in order. When the server does not respond, they go
// to disk and are sent again as soon as it is back.
type sender struct {
	cfg    Config
	client *http.Client
	ch     chan []byte
	seq    int64
	down   bool
}

func newSender(cfg Config) (*sender, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("invalid server URL: %q (expected https://host:8443)", cfg.Server)
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && !cfg.AllowHTTP && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("http:// would send the data and the token in clear text: use https://, or BN_ALLOW_HTTP=1 if the link is already encrypted")
	}
	if err := os.MkdirAll(cfg.SpoolDir, 0o700); err != nil {
		return nil, err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Fingerprint != "" {
		want, err := hex.DecodeString(strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(cfg.Fingerprint), "sha256:"), ":", ""))
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("invalid certificate fingerprint (expected 64 hexadecimal digits)")
		}
		// The server certificate is self-signed: require exactly that one.
		t.TLSClientConfig.InsecureSkipVerify = true
		t.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server presented no certificate")
			}
			if got := sha256.Sum256(cs.PeerCertificates[0].Raw); !bytes.Equal(got[:], want) {
				return fmt.Errorf("the server certificate is not the expected one (got SHA256:%x)", got)
			}
			return nil
		}
	}
	return &sender{cfg: cfg, client: &http.Client{Transport: t, Timeout: 30 * time.Second}, ch: make(chan []byte, 16)}, nil
}

func (s *sender) queue(b *proto.Batch) {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if err := json.NewEncoder(z).Encode(b); err != nil {
		log.Printf("unreadable batch: %v", err)
		return
	}
	z.Close()
	s.ch <- buf.Bytes()
}

func (s *sender) close() { close(s.ch) }

func (s *sender) run(ctx context.Context) {
	retry := time.NewTimer(0)
	backoff := time.Second
	next := func(ok bool) {
		if ok {
			backoff = time.Second
			retry.Reset(0)
		} else {
			retry.Reset(backoff)
			backoff = min(backoff*2, time.Minute)
		}
	}
	waiting := true // a send from the spool is scheduled
	for {
		select {
		case b, ok := <-s.ch:
			if !ok {
				return
			}
			if ctx.Err() != nil || waiting { // oldest first
				s.store(b)
				if !waiting {
					waiting = true
					next(false)
				}
				continue
			}
			if err := s.post(b); err != nil {
				s.fail(err)
				s.store(b)
				waiting = true
				next(false)
			}
		case <-retry.C:
			files := s.spooled()
			if len(files) == 0 {
				waiting = false
				s.up()
				continue
			}
			b, err := os.ReadFile(files[0])
			if err == nil {
				err = s.post(b)
			}
			if err != nil && !os.IsNotExist(err) {
				s.fail(err)
				next(false)
				continue
			}
			s.up()
			os.Remove(files[0])
			next(true)
		}
	}
}

func (s *sender) fail(err error) {
	if !s.down {
		log.Printf("server unreachable, data is being kept on disk: %v", err)
	}
	s.down = true
}

func (s *sender) up() {
	if s.down {
		log.Printf("server reachable again")
	}
	s.down = false
}

func (s *sender) spooled() []string {
	f, _ := filepath.Glob(filepath.Join(s.cfg.SpoolDir, "*.gz"))
	slices.Sort(f)
	return f
}

func (s *sender) store(b []byte) {
	s.seq = max(s.seq+1, time.Now().UnixNano())
	name := filepath.Join(s.cfg.SpoolDir, fmt.Sprintf("%020d.gz", s.seq))
	if err := os.WriteFile(name+".tmp", b, 0o600); err != nil {
		log.Printf("batch lost, cannot write it: %v", err)
		os.Remove(name + ".tmp")
		return
	}
	os.Rename(name+".tmp", name)
	files := s.spooled()
	var size int64
	for i := len(files) - 1; i >= 0; i-- {
		if st, err := os.Stat(files[i]); err == nil {
			size += st.Size()
		}
		if size > s.cfg.SpoolMax {
			log.Printf("spool full: deleting the %d oldest batches", i+1)
			for _, f := range files[:i+1] {
				os.Remove(f)
			}
			return
		}
	}
}

// post returns nil when the batch is settled: accepted, or rejected for good.
func (s *sender) post(b []byte) error {
	req, err := http.NewRequest("POST", strings.TrimRight(s.cfg.Server, "/")+"/api/ingest", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	req.Header.Set("X-BN-Time", strconv.FormatInt(time.Now().UnixMilli(), 10)) // clock skew distorts the timeline
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	r, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(r.Body, 300))
	io.Copy(io.Discard, r.Body)
	switch {
	case r.StatusCode < 300:
		return nil
	case r.StatusCode == http.StatusBadRequest || r.StatusCode == http.StatusRequestEntityTooLarge:
		log.Printf("batch rejected by the server: %s", bytes.TrimSpace(msg))
		return nil
	}
	return fmt.Errorf("%s: %s", r.Status, bytes.TrimSpace(msg))
}
