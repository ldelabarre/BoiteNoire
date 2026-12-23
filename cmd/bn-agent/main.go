// bn-agent collects the activity of a Linux machine and sends it to bn-server.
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
	c := agent.Config{Version: version, Token: os.Getenv("BN_TOKEN"), AllowHTTP: os.Getenv("BN_ALLOW_HTTP") == "1", Protect: os.Getenv("BN_PROTECT") == "1"}
	var spoolMB int64
	flag.StringVar(&c.Server, "server", os.Getenv("BN_SERVER"), "server URL, https://host:8443 (BN_SERVER)")
	flag.StringVar(&c.Fingerprint, "fingerprint", os.Getenv("BN_FINGERPRINT"), "SHA-256 fingerprint of the server certificate (BN_FINGERPRINT)")
	flag.StringVar(&c.SpoolDir, "spool", env("BN_SPOOL", "/var/lib/boitenoire-agent"), "on-disk spool used while the server is unreachable (BN_SPOOL)")
	flag.Int64Var(&spoolMB, "spool-max", 512, "maximum spool size, in MB")
	flag.DurationVar(&c.Flush, "flush", 2*time.Second, "interval between two uploads")
	v := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *v {
		fmt.Println(version)
		return
	}
	c.SpoolMax = spoolMB << 20
	if c.Server == "" || c.Token == "" {
		log.Fatal("BN_SERVER and BN_TOKEN are required; 'bn-server agent add NAME' provides them")
	}
	if c.Flush < 100*time.Millisecond {
		log.Fatal("-flush: 100ms minimum")
	}
	if os.Geteuid() != 0 {
		log.Fatal("bn-agent must run as root to load its eBPF probes")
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
