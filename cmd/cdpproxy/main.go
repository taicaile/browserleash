package main

import (
	"io"

	"github.com/taicaile/browserleash/internal/cli"
	"github.com/taicaile/browserleash/internal/updater"
)

// newUpdateChecker is overridden in unit tests to point at an httptest.Server.
var newUpdateChecker = updater.NewChecker

func main() {
	cli.NewUpdateChecker = newUpdateChecker
	cli.Main()
}

func run(args []string, stdout, stderr io.Writer) error {
	orig := cli.NewUpdateChecker
	cli.NewUpdateChecker = newUpdateChecker
	defer func() { cli.NewUpdateChecker = orig }()
	return cli.Run(args, stdout, stderr)
}
