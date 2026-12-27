# bored

A headless proxy runtime that proxies, routes and captures traffic by a [configuration file](config/testdata/full.yaml).

## REST API

`admin.api.listen` serves the REST API at a port, or at a unix socket that only the user bored runs as, and root, may connect to:

```yaml
admin:
  api:
    listen: unix:///run/bored.sock
    endpoints: [status, connections]
  metrics:
    listen: unix:///run/bored.sock # the same: one socket serves both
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

The metrics are at `admin.metrics.listen`: `Metrics` of a client made of that address reads them, which is the client above where the two are the same.
