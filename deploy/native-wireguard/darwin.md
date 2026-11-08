# macOS native WireGuard package

The client uses the official wireguard-go engine with utun. A real macOS install must validate the required privilege or Network Extension entitlement, code signature, notarization profile, tunnel address, target route, and handshake.

The package build only proves that the macOS binary compiles; it does not prove Network Extension distribution or DNS/kill-switch behavior.
