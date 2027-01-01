//go:build !darwin || !cgo

package main

func newToolIconLoader() func(string, string) string { return nil }
