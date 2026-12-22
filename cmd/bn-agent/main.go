// bn-agent collecte l'activité d'une machine Linux et l'envoie à bn-server.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"boitenoire/internal/agent"
)

var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	log.SetFlags(0)
	c := agent.Config{Version: version, Token: os.Getenv("BN_TOKEN"), AllowHTTP: os.Getenv("BN_ALLOW_HTTP") == "1"}
	var spoolMB int64
	flag.StringVar(&c.Server, "server", os.Getenv("BN_SERVER"), "adresse du serveur, https://machine:8443 (BN_SERVER)")
	flag.StringVar(&c.Fingerprint, "fingerprint", os.Getenv("BN_FINGERPRINT"), "SHA-256 du certificat du serveur (BN_FINGERPRINT)")
	flag.StringVar(&c.SpoolDir, "spool", env("BN_SPOOL", "/var/lib/boitenoire-agent"), "réserve sur disque quand le serveur est injoignable (BN_SPOOL)")
	flag.Int64Var(&spoolMB, "spool-max", 512, "taille maximale de la réserve, en Mo")
	flag.DurationVar(&c.Flush, "flush", 2*time.Second, "intervalle entre deux envois")
	v := flag.Bool("version", false, "affiche la version")
	flag.Parse()
	if *v {
		fmt.Println(version)
		return
	}
	c.SpoolMax = spoolMB << 20
	if c.Server == "" || c.Token == "" {
		log.Fatal("BN_SERVER et BN_TOKEN sont nécessaires ; « bn-server agent add NOM » les donne")
	}
	if c.Flush < 100*time.Millisecond {
		log.Fatal("-flush : 100ms au minimum")
	}
	if os.Geteuid() != 0 {
		log.Fatal("bn-agent doit être lancé par root pour charger ses sondes eBPF")
	}
	var err error
	if c.Files, err = agent.ParseFiles(os.Getenv("BN_FILES"), os.Getenv("BN_FILES_READ"), os.Getenv("BN_FILES_IGNORE")); err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := agent.Run(ctx, c); err != nil {
		log.Fatal(err)
	}
}
