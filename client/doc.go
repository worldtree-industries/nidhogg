// Package client is the layer other Projects import to use nidhogg: declare
// and read their own Secrets, call other services with Service Tokens, and
// verify the Service Tokens other services call with.
//
//	nidhogg := client.New(ctx)
//
//	// Declaring a Secret is all it takes for it to exist.
//	sessionKey := nidhogg.Secret("session-key", client.RotateEvery(30*24*time.Hour))
//	key, err := sessionKey.Value(ctx)
//
//	// Call another service as this one.
//	billing := &http.Client{Transport: nidhogg.Transport("billing-server", nil)}
//
//	// Serve only authenticated services.
//	r.Use(nidhogg.Authenticated)
//
// A program proves its Identity to nidhogg with a Kubernetes service account
// token issued for the audience "nidhogg", which Brokkr mounts into every
// Deployable at DefaultTokenFile (see docs/brokkr-contract.md).
//
// client may import only models, so importing it never pulls in this
// Project's internals.
package client
