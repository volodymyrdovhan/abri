package app_test

// The canary values of the phase 1 to 3 fixtures, for the snapshot canary test of phase 5. The
// suite that searches every surface for them is cmd/abri TestSC003Canaries, which reads them from
// testdata/canaries.yaml (spec FR-602).

// canaries are planted in the canary-settings-env fixture, in its env block and its permission
// rules. Each is built from a unique sentinel, so no substring of 8 or more characters can occur
// by chance (epic SC-003 method).
var canaries = []string{
	"qZ7xR2vKm9TpL4wJ8sNc3Fh",
	"Yb5mQ1tW8zXk3RvP6nLd9Gs",
	"Hj4pV7cN2wQz9KmT5xRb1Lf",
	"Wd8kF3sZ6qM1vXn9TpJ4hBc",
	// Planted in permission rules: a credential-named flag, a header, an assignment and the
	// password of a URL (research R15).
	"SHYqIuLypnGdT84Q3fANcqH",
	"Me9Zlrr4CoYdOTaGqsEOaou",
	"KTITRHpppqikTntvNNKKWth",
	"0LWJ9G0WIb9YIkewcyqea40",
}

// State-file canaries are planted in the neighbouring keys of a state file: the account, an
// identifier, a session's first prompt, another project's server settings and history text. Managed
// canaries are planted in managed env blocks and rules, including a rule the merge drops because it
// reduces to an earlier one (SC-203).
var (
	// sandboxCanaries sit in secret-bearing positions of sandbox values: a URL password in a domain
	// and in a directory, a credential-named flag and assignment in excludedCommands, a
	// credential-named query value in a path, and a discarded mask field (SC-003, FR-229).
	sandboxCanaries   = []string{"sbA1x7Qm4ZkPw", "sbB2y8Rn5ZlQx", "sbC3z9So6ZmRy", "sbD4a1Tp7ZnSz", "sbE5b2Uq8ZoTa", "sbF6c3Vr9ZpUb"}
	stateCanaries     = []string{"xK3vQ9mT2pLw", "yH7nB4rZ8sFd", "zW1cJ6gV5aNe", "uP2tM8kX9bQy", "vR5dL3hC7fSz", "tG4wY1jN6mKa"}
	managedCanaries   = []string{"qB6xN2vT8mLr", "wE9yH3kP5cJs", "eD4zF7nG1aXt", "rM8uQ2bV6wKh"}
	extensionCanaries = map[string][]string{
		"canary-3a-config":  {"cfgA1mJ8vN5qXsZ9", "hookB2rK7tQ3vWnP", "headC3xL8nP5kVmZ", "bareHookA7mX4nQ2"},
		"canary-3a-state":   {"stateD4pF8zS2cQmL", "otherE5uG9nJ3bVkR"},
		"canary-3a-project": {"projF6vH2pK4cWrS", "projG7wJ3rL5dXsT", "projH8xK4sM6eYtU", "projJ9yL5tN7fZuV", "projK1zM6vP8gAwW", "projL2aN7wQ9hBxX", "projM3bP8xR1jCyY", "bareMcpB9pL5sR3", "encodedKeyC8rT6wV4", "multiAtD4vR8tK6"},
		"canary-3a-managed": {"mgdN4cQ9yS2kDzZ", "mgdP5dR1zT3mEaA", "mgdQ6eS2aU4nFbB", "mgdR7fT3bV5pGcC", "mgdS8gU4cW6qHdD"},
	}
)
