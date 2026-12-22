// bn-server reçoit l'activité des machines et sert l'interface web.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"boitenoire/internal/server"
)

var version = "dev"

const usage = `Usage : bn-server [options] COMMANDE

  serve                démarre le serveur (par défaut)
  agent add NOM        inscrit une machine et affiche la configuration de son agent
  agent token NOM      remplace le jeton d'une machine
  agent remove NOM     efface une machine et toutes ses données
  passwd               change le mot de passe de l'interface (lu sur l'entrée standard)

Options :
`

func main() {
	log.SetFlags(0)
	data := flag.String("data", env("BN_DATA", "/var/lib/boitenoire"), "répertoire des données (BN_DATA)")
	addr := flag.String("listen", env("BN_LISTEN", ":8443"), "adresse d'écoute (BN_LISTEN)")
	cert := flag.String("tls-cert", os.Getenv("BN_TLS_CERT"), "certificat PEM ; vide : certificat auto-signé créé au premier démarrage (BN_TLS_CERT)")
	key := flag.String("tls-key", os.Getenv("BN_TLS_KEY"), "clé privée PEM (BN_TLS_KEY)")
	plain := flag.Bool("http", os.Getenv("BN_HTTP") == "1", "sert en HTTP, derrière un relais qui chiffre (BN_HTTP=1)")
	keep := flag.Duration("keep", duration("BN_KEEP", 30*24*time.Hour), "durée de conservation (BN_KEEP, par exemple 720h)")
	dns := flag.Bool("dns", os.Getenv("BN_DNS") != "0", "cherche le nom DNS des adresses extérieures (BN_DNS=0 pour ne pas le faire)")
	aiURL := flag.String("ai-url", os.Getenv("BN_AI_URL"), "adresse d'un serveur llama.cpp qui rédige des règles Sigma, par exemple http://127.0.0.1:8080 (BN_AI_URL)")
	aiModel := flag.String("ai-model", os.Getenv("BN_AI_MODEL"), "nom du modèle (BN_AI_MODEL)")
	aiWait := flag.Duration("ai-timeout", duration("BN_AI_TIMEOUT", 10*time.Minute), "temps laissé au modèle pour une règle (BN_AI_TIMEOUT)")
	v := flag.Bool("version", false, "affiche la version")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage); flag.PrintDefaults() }
	flag.Parse()
	if *v {
		fmt.Println(version)
		return
	}
	if (*cert == "") != (*key == "") {
		log.Fatal("-tls-cert et -tls-key vont ensemble")
	}
	if *keep < time.Hour {
		log.Fatal("-keep : une heure au minimum")
	}
	// Une erreur ici ne prive que de l'IA : la collecte passe d'abord.
	ai, err := server.NewAI(*aiURL, *aiModel, os.Getenv("BN_AI_KEY"), *aiWait)
	if err != nil {
		log.Printf("BN_AI_URL : %v ; les règles Sigma ne pourront pas être rédigées par l'IA", err)
	}
	st, err := server.OpenStore(*data)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	if err := run(st, *data, *addr, *cert, *key, *plain, *dns, *keep, ai); err != nil {
		st.Close()
		log.Fatal(err)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func duration(k string, def time.Duration) time.Duration {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		log.Fatalf("%s : %v", k, err)
	}
	return d
}

func run(st *server.Store, data, addr, cert, key string, plain, dns bool, keep time.Duration, ai *server.AI) error {
	own := cert == "" && !plain
	if own {
		cert, key = filepath.Join(data, "cert.pem"), filepath.Join(data, "key.pem")
	}
	switch a := flag.Args(); {
	case len(a) == 0 || len(a) == 1 && a[0] == "serve":
		return serve(st, addr, cert, key, plain, own, dns, keep, ai)
	case len(a) == 3 && a[0] == "agent" && (a[1] == "add" || a[1] == "token"):
		f := st.AddHost
		if a[1] == "token" {
			f = st.NewToken
		}
		fp := ""
		if own {
			if err := ensureCert(cert, key); err != nil {
				return err
			}
			var err error
			if fp, err = fingerprint(cert); err != nil {
				return err
			}
		}
		tok, err := f(a[2])
		if err != nil {
			return err
		}
		host, _ := os.Hostname()
		_, port, _ := net.SplitHostPort(addr)
		fmt.Printf("# /etc/boitenoire/agent.conf sur %s (le jeton ne sera plus affiché)\nBN_SERVER=https://%s:%s\nBN_TOKEN=%s\n", a[2], host, port, tok)
		if fp != "" {
			fmt.Printf("BN_FINGERPRINT=%s\n", fp)
		}
		return nil
	case len(a) == 3 && a[0] == "agent" && a[1] == "remove":
		return st.RemoveHost(a[2])
	case len(a) == 1 && a[0] == "passwd":
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1024))
		if err != nil {
			return err
		}
		return st.SetPassword(strings.TrimRight(string(b), "\r\n"))
	}
	flag.Usage()
	os.Exit(2)
	return nil
}

func serve(st *server.Store, addr, cert, key string, plain, own, dns bool, keep time.Duration, ai *server.AI) error {
	if !st.HasPassword() {
		p := rand.Text()[:16]
		if err := st.SetPassword(p); err != nil {
			return err
		}
		log.Printf("mot de passe de l'interface, affiché cette seule fois : %s", p)
	}
	h := &server.Server{Store: st, Version: version, Secure: !plain, AI: ai}
	srv := &http.Server{Addr: addr, Handler: h.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		for {
			if err := st.Expire(ctx, keep); err != nil && ctx.Err() == nil {
				log.Printf("effacement des données anciennes : %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
			}
		}
	}()
	if dns {
		go st.ResolveNames(ctx)
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	var err error
	if plain {
		log.Printf("en écoute sur http://%s (sans chiffrement)", addr)
		err = srv.ListenAndServe()
	} else {
		if own {
			if err := ensureCert(cert, key); err != nil {
				return err
			}
			fp, err := fingerprint(cert)
			if err != nil {
				return err
			}
			log.Printf("certificat auto-signé, empreinte SHA-256 : %s", fp)
		}
		log.Printf("en écoute sur https://%s", addr)
		err = srv.ListenAndServeTLS(cert, key)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ensureCert crée le certificat auto-signé s'il manque. Un fichier vide, laissé
// par une coupure de courant, compte comme manquant ; un fichier abîmé autrement
// reste en place, car les agents connaissent peut-être son empreinte.
func ensureCert(cert, key string) error {
	if filled(cert) && filled(key) {
		return nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host, Organization: []string{"Boîte noire"}}, DNSNames: []string{host, "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	if err := writeSynced(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return writeSynced(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func filled(f string) bool {
	st, err := os.Stat(f)
	return err == nil && st.Size() > 0
}

// writeSynced écrit f en entier ou pas du tout, même si la machine s'éteint.
func writeSynced(f string, b []byte, mode os.FileMode) error {
	t, err := os.OpenFile(f+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = t.Write(b)
	if err = errors.Join(err, t.Sync(), t.Close()); err != nil {
		os.Remove(t.Name())
		return err
	}
	if err := os.Rename(t.Name(), f); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(f))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func fingerprint(cert string) (string, error) {
	b, err := os.ReadFile(cert)
	if err != nil {
		return "", err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return "", fmt.Errorf("%s : certificat illisible", cert)
	}
	return fmt.Sprintf("%x", sha256.Sum256(p.Bytes)), nil
}
