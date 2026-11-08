# Windows native WireGuard package

The client uses the official wireguard-go engine with Wintun. The package must be installed with administrator rights and must ship the pinned Wintun runtime DLL beside tunnel-client.exe. Validate the installed adapter, tunnel address, target route, and handshake on a real Windows machine.

The package build only proves that the Windows binary compiles; it does not prove driver installation, firewall policy, or service recovery.
