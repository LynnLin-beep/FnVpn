package main

import (
	"fmt"
	"os"

	"github.com/fnosvpn/fnosvpn/internal/config"
)

// versionString 由 -ldflags "-X main.version=..." 覆盖。
var version = "dev"

func versionString() string { return version }

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Printf("fnosvpn %s\n", versionString())
		return
	}
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(2)
	}
	_ = cfg // 后续任务接线
	fmt.Fprintln(os.Stderr, "serve: not implemented yet")
	os.Exit(1)
}
