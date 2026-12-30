# https-guard

An HTTPS client for links you don't fully control: a catalog, a plugin's request, a link a user pasted. Built on
[`reqwest`](https://crates.io/crates/reqwest) with the system's TLS.

- HTTPS only, and no user name or password in the link.
- Public addresses only: no localhost, LAN, link-local or reserved ranges, written out or reached through DNS
  (IPv6 forms that carry an IPv4 address included).
- Redirects only within the first host, 5 at most: a credential header never travels to another host.
- No cookies, no proxy, no `Host`, `Cookie`, `Origin`, `Sec-*` or framing headers from the caller.
- Sent bodies up to 1 MB (`max_sent` to change it), answers up to 2 MB (`max_body`), 15 s per request.
- A large body on a slow connection needs longer than 15 s: `slow_upload` adds the time it takes to send, up to 2
  minutes in all.
- A long answer (an AI's) can be read as it comes with `stream`: the same rules, 15 s to the status, then up to
  60 s between two pieces (`idle`) and 64 MB in all (`max_stream`). Dropping the stream closes the connection.
- `Error::is_timeout` and `Error::is_too_large` tell these two refusals from the others.
- `Debug` never shows header values, a link's query or a body; errors leave the link out.

```rust
let client = https_guard::Client::new()?;
let req = https_guard::Request { url: "https://api.example.com/v1/items".into(), ..Default::default() };
let res = client.fetch(&req).await?; // status, content_type, body bytes

let mut stream = client.stream(&req).await?; // status, content_type, then the pieces
while let Some(piece) = stream.next().await? { /* bytes as they came, not lines */ }
```

What it does not do: handle cookies or sign-ins, retry, or reach local servers (use a plain client for
`localhost`).

License: MIT.
