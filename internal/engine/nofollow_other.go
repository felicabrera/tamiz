//go:build !unix

package engine

// oNoFollow is not available on this platform. The ModSecurity engines need
// Docker with Linux containers, which the harness only supports on Unix hosts.
const oNoFollow = 0
