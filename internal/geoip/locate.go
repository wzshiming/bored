package geoip

import (
	"context"
	"net/netip"

	"github.com/wzshiming/bored/internal/ways/route"
)

// Locate tells where addr is, as the routes ask it: an address that is not public is private, with or without the
// databases.
func (r *Resolver) Locate(ctx context.Context, addr netip.Addr) (route.Location, error) {
	if !Public(addr) {
		return route.Location{Private: true}, nil
	}
	info, err := r.Resolve(ctx, addr)
	return route.Location{Country: info.Country, ASN: info.ASN}, err
}
