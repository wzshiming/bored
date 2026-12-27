# bored

A headless proxy runtime that proxies, routes and captures traffic by a [configuration file](config/testdata/full.yaml).

## REST API

`api.listen` serves the REST API at a port, or at a unix socket that only the user bored runs as, and root, may connect to:

```yaml
api:
  listen: unix:///run/bored.sock
  endpoints: [status, connections]
```

```bash
curl --unix-socket /run/bored.sock http://localhost/apis/status
```

Go programs ask it with the package [client](client):

```go
c, err := client.New("unix:///run/bored.sock", "")
if err != nil {
	return err
}
defer c.Close()
status, err := c.Status(ctx)
```

The metrics are at `metrics.listen`, another address: `Metrics` of a client made of that one reads them.
