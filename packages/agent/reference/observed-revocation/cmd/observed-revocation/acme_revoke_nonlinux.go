//go:build !linux

package main

import (
	"errors"
	"io"
)

func runACME(io.Reader, io.Writer) error {
	return errors.New("ACME revocation requires Linux")
}
