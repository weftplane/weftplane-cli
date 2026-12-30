// Command wftctl is the Weftplane platform CLI binary (C10 contract).
package main

import (
	"fmt"
	"os"

	"github.com/weftplane/weftplane-cli/internal/cli"
)

func main() {
	root := cli.NewRoot()
	if err := root.Execute(); err != nil {
		code, msg := cli.ExitStatus(err)
		if msg != "" {
			fmt.Fprintln(os.Stderr, "error:", msg)
		}
		os.Exit(code)
	}
}
