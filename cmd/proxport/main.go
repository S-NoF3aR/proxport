package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	checkOnly := flag.Bool("check", false, "validate the config file and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags] [config.yaml]\n\n", os.Args[0])
		fmt.Fprintln(flag.CommandLine.Output(), "Forwards TCP/UDP ports on the host to VM services. The config path defaults to config.yaml.")
		fmt.Fprintln(flag.CommandLine.Output())
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println("proxport", version)
		return
	}
	if flag.NArg() > 1 {
		flag.Usage()
		os.Exit(2)
	}

	configPath := "config.yaml"
	if flag.NArg() == 1 {
		configPath = flag.Arg(0)
	}

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)

	cfg, err := loadConfig(configPath)
	if err != nil {
		logger.Fatalf("failed to load config %s: %v", configPath, err)
	}
	if *checkOnly {
		// Also load the certificates, so a missing or unreadable key shows
		// up here (for example in systemd's ExecStartPre) and not at start.
		for _, rule := range cfg.Forwards {
			if !rule.hasTLS() {
				continue
			}
			if _, err := newCertReloader(rule.TLSCertFile, rule.TLSKeyFile, logger); err != nil {
				logger.Fatalf("rule %q: %v", rule.displayName(), err)
			}
		}
		fmt.Printf("%s: OK (%d forward rules)\n", configPath, len(cfg.Forwards))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Printf("proxport %s starting", version)
	if err := NewApp(cfg, logger).Run(ctx); err != nil {
		logger.Fatalf("proxport exited with error: %v", err)
	}
}
