// Package cred attaches credentials to outbound HTTP requests: a [TokenSource]
// produces a [Token], a [Signer] modifies a request in place, [AsSigner] turns
// a TokenSource into a Signer, [Basic] builds the Token of HTTP Basic
// credentials and [NewTransport] signs a clone of every request a
// [net/http.Client] sends. When the source is an [Invalidator], the first 401
// answer to a request invalidates the token it carried, which [CachedSource]
// drops at most once every 30s, and a request whose body can be replayed is
// retried once when the source yields another token. A credential that AsSigner
// or NewTransport cannot attach fails with an error that wraps [ErrCredential],
// so callers can tell it from a transport error. The transport sends no request
// that follows a redirect: the client that follows one gets [ErrRedirect],
// which does not wrap ErrCredential. [NewCachedSource] memoizes tokens until
// shortly before they expire; the sources cover the OAuth client_credentials
// and refresh_token grants, Azure managed identities and GCE metadata, each
// exchange bounded by the Timeout of its config; [NewSigV4] signs with AWS
// Signature Version 4, and [LoadClientTLS] builds mutual TLS configs, reloading
// the key pair at an interval when asked. [NewLogin] signs with the session
// that a login by one POST opens, one for each tenant that [WithTenant] names,
// and spaces the logins out after a failure. No caller waits for the log of a
// failed refresh, login or reload, so its handler may use the source that
// failed. A record may follow the answer to its caller: the log must still take
// it then, the request whose context values it carries may be over, and a
// program that ends right after a failure may lose it. Token and login
// endpoints must be https, or http to a loopback host, and are reached through
// clients that refuse redirects; cloud metadata services may also be plain http
// on link-local addresses or the GCE metadata name. Secrets are held in
// [secret.Value], which never prints them. Every TokenSource, Signer and
// transport the package returns is safe for concurrent use, and a Token that a
// TokenSource returns may be shared, so its callers must not modify it. A
// CachedSource comes from NewCachedSource; the zero value of every other struct
// type is ready to use, and its methods only read it, so it is safe for
// concurrent use while nothing modifies it.
package cred
