# Network access

This page lists the hosts scmuggler talks to and describes certificate
checks, proxies, timeouts, retries, and redirects.

scmuggler talks to `auth.apps.paloaltonetworks.com`,
`api.strata.paloaltonetworks.com`, and, for AI Security,
`api.sase.paloaltonetworks.com` over HTTPS with the `reqwest` crate and
rustls. The same token is used for both API hosts.

- The server certificate is always checked against the operating system's
  trust store and against the host name. There is no option to skip the
  check. A corporate CA installed in the system store is trusted. On Linux,
  `SSL_CERT_FILE` replaces the system roots with the certificates in that
  file and `SSL_CERT_DIR` is read too, so whoever controls the environment
  of the process decides which CAs are trusted.
- Set `HTTPS_PROXY` (or `https_proxy`, or `ALL_PROXY`) to `http://host:port`
  or `http://user:password@host:port` to go through a forward proxy with
  CONNECT. `NO_PROXY` takes a comma-separated list of host names (subdomains
  match), IP addresses, IP ranges such as `10.0.0.0/8`, or `*`. An entry
  must not carry a port: `host:8443` does not match `host`. SOCKS proxies
  are not supported. An empty `HTTPS_PROXY` turns the proxy off even when
  `https_proxy` is set. A proxy value that is not a URL at all is ignored
  and the request goes direct. A value without a scheme is read as
  `http://`, and a mistyped port is not detected, so check the value.
- With an `http://` proxy, the proxy user and password are sent to the proxy
  without encryption. The tenant credentials and the token travel inside TLS
  and the proxy cannot read them.
- A connect attempt may take 10 seconds, and a request 60 seconds from
  sending it to the last byte of the response. A read that stalls near the
  end can stretch one attempt to about two minutes.
- Read requests and the token request are tried up to four times after HTTP
  429, 500, 502, 503, or 504 and after a network error, with a growing pause
  that follows `Retry-After` when the server sends one. Each retry prints a
  line to stderr. Write requests are never retried.
- Redirects are reported as errors and are never followed.
