# NTLM proxy for integration tests

A Squid proxy that requires NTLM authentication on every request, checked by Samba's `ntlm_auth`
against a Samba AD domain controller in the same container. It runs the same Windows-compatible
NTLM implementation that corporate proxies use, which the in-process fake proxy in
`fakeproxy_test.go` cannot.

```sh
docker compose -f testdata/ntlm-proxy/compose.yaml up --build --wait
go test -tags ntlmproxy -run TestRealProxy -v ./...
docker compose -f testdata/ntlm-proxy/compose.yaml down -v
```

The proxy listens on `127.0.0.1:3128`. The domain is `CORP` (realm `CORP.EXAMPLE`) and has one
account, `alice` with password `Pa55w0rd!`. The `target` service is a small HTTP server that only
the proxy can reach, at `target:8080`.

The container log shows each CONNECT with the user Squid authenticated, for example
`TCP_TUNNEL/200 CONNECT target:8080 CORP\alice`.
