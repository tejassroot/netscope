// Command netscope provides a high-concurrency Go network scanner powered by Nmap.
package main

import (
	"os"

	"github.com/tejassroot/netscope/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
