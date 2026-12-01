package wireguard

import (
	"errors"
	"fmt"
	"strings"
)

func validateInterfaceName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("WireGuard interface name is required")
	}
	if strings.ContainsAny(name, " /\\\t\r\n\"'") {
		return fmt.Errorf("invalid WireGuard interface name %q", name)
	}
	return nil
}
