//go:build !linux && !windows

package main

func makeRaw(int) (func(), error) { return nil, errNotLinux }

func termWidth(int) int { return 80 }
