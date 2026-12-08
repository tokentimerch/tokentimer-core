//go:build windows

package main

import (
	"context"
	"os"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	log := &securityLog{}
	if err := runObserver(context.Background(), os.Stdin, os.Stdout, log, os.Getpid()); err != nil {
		os.Exit(1)
	}
}
