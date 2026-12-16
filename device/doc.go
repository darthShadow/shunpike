// Package device connects an app to one host over the direct path from a
// phone, tablet, TV or computer. It decides when the engine runs, advises the
// app to use the direct path or its own network stack, and carries direct
// requests through a token-scoped loopback gateway. The app keeps its own
// sign-in, HTTP stack and player; a route holds the media headers the app
// gives it, such as its authorization, in memory only.
//
// The API is unreleased until the core release tag: signatures can still change
// before it.
//
// A caller creates one Client per host and account, describes the host with
// SetHost, answers the credential requests that Status lists, reports intent
// with NoteIntent, asks Advise which path to use, and opens a Route for each
// direct request it wants carried. Every action the Client needs from the app
// stays in Status until the call that satisfies it.
package device
