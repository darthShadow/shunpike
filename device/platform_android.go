package device

import "tailscale.com/net/netmon"

// On Android the engine reads the default route from a name the app pushes.
func init() { netHooks.setDefaultRoute = netmon.UpdateLastKnownDefaultRouteInterface }
