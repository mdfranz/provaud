// Package model holds provider-neutral types.
package model

// Coverage says how much of an account a collection could see.
type Coverage struct {
	// Partial is true when the credential could not see the whole account.
	Partial bool `json:"partial"`
	// Reason explains a partial collection.
	Reason string `json:"reason,omitempty"`
}
