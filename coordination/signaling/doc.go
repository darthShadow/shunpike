// Package signaling serves the discovery-only DERP region of the coordination
// protocol: Region admits device and host streams, checks each frame against the
// protocol envelope and relays discovery packets between a paired host and device.
//
// The package is separate from coordination/server so that importing the
// coordinator alone compiles no Tailscale package. Region needs the DERP server
// and Tailscale's key types, and server needs none of them. signaling imports
// server and protocol; nothing in server imports signaling.
package signaling
