// Package geoip is the section geoip of the configuration, and tells where an
// IP address is: its country and the autonomous system announcing it. The
// databases come from github.com/wzshiming/iplocation; Settings.Targets tells
// what is to be downloaded for them.
//
// The routes ask it by Resolver.Locate and Resolver.ResolveHost, which block
// until they have the answer, as the routes need it before they act.
// ErrDisabled and ErrNamesDisabled are their errors. The API asks a Locator,
// which answers at once what is known and finds the rest in the background.
package geoip
