package download

import "net/url"

// withoutSecrets is the URL raw as the log and the errors tell it: its user and its query, either of which may be a
// password or a token, are masked.
func withoutSecrets(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid url>"
	}
	if u.User != nil {
		u.User = url.User("xxxxx")
	}
	if u.RawQuery != "" {
		u.RawQuery = "xxxxx"
	}
	return u.String()
}
