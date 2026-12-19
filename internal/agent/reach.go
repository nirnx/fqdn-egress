package agent

import (
	"context"
	"net"
	"net/http"

	"k8s.io/client-go/rest"
)

// Reacher returns what RunConfig.Reach asks for the API server of cfg, and the address it
// asks: one TCP connection, closed as soon as it is answered. It returns nil when the
// client itself would not connect to that address (a proxy, a dial function of its own):
// there is nothing to learn from asking it directly then.
func Reacher(cfg *rest.Config) (func(context.Context) error, string, error) {
	u, _, err := rest.DefaultServerUrlFor(cfg)
	if err != nil {
		return nil, "", err
	}
	if cfg.Dial != nil {
		return nil, "", nil
	}
	proxy := cfg.Proxy
	if proxy == nil {
		proxy = http.ProxyFromEnvironment
	}
	if via, err := proxy(&http.Request{URL: u}); err != nil || via != nil {
		return nil, "", nil
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	address := net.JoinHostPort(u.Hostname(), port)
	return func(ctx context.Context) error {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", address)
		if err != nil {
			return err
		}
		return conn.Close()
	}, address, nil
}
