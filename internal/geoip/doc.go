// Package geoip is the section geoip of the configuration, and tells where an
// IP address is: its country and the autonomous system announcing it. The
// databases come from github.com/wzshiming/iplocation; Settings.Targets tells
// what is to be downloaded for them.
//
// The routes ask it by Resolver.Locate and Resolver.ResolveHost, which block
// until they have the answer, as the routes need it before they act.
// ErrDisabled and ErrNamesDisabled are their errors.
package geoip
