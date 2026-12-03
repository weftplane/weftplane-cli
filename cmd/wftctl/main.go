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
		code := 1
		msg := err.Error()
		var ec *cli.ExitCoder
		if asExitCoder(err, &ec) {
			code = ec.Code
			if ec.Err != nil {
				msg = ec.Err.Error()
			} else {
				msg = ""
			}
		}
		if msg != "" {
			fmt.Fprintln(os.Stderr, "error:", msg)
		}
		os.Exit(code)
	}
}

func asExitCoder(err error, target **cli.ExitCoder) bool {
	for err != nil {
		if ec, ok := err.(*cli.ExitCoder); ok {
			*target = ec
			return true
		}
		type unwrappable interface{ Unwrap() error }
		u, ok := err.(unwrappable)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
