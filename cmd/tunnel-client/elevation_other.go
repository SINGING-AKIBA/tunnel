//go:build !windows

package main

import "tunnel/internal/client"

func waitForPreviousDesktop() error            { return nil }
func enableDesktopElevation(*client.Dashboard) {}
