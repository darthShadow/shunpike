// Package device connects an app to one host over the direct path from a
// phone, tablet, TV or computer. It decides when the engine runs, advises the
// app to use the direct path or its own network stack, and carries only direct
// GET and HEAD requests, through a token-scoped loopback gateway. The app
// keeps its own sign-in and HTTP stack; a route holds the request headers the
// app gives it, such as its authorization, in memory only.
//
// A caller creates one Client per host and account, describes the host with
// SetHost, answers the credential requests that Status lists, reports intent
// with NoteIntent, asks Advise which path to use, and opens a Route for each
// direct request it wants carried. Every action the Client needs from the app
// stays in Status until the call that satisfies it. When the coordination
// service lists explicit signaling regions, a Client expects region ID 0.
//
// CheckSpeed and FullSpeed test the direct or the regular route against the
// speed test handler the host mounts at Host.SpeedTestURL, and SetSpeedWatch
// lets the Client check the regular route by itself when Direct is too slow for
// a route. PlaybackSpeed tests nothing: it returns the lower bound on the direct
// path's speed that a download through a Route showed last, for up to 30 s.
//
// A Client's methods are safe to call from several goroutines.
package device
