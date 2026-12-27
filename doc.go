// Package bored is a headless proxy runtime: it proxies, routes and captures traffic by a configuration file, until it is
// stopped. What the configuration names by URL it downloads itself. It shows no user interface, changes no setting of the
// desktop and installs no service. The captures need the process to have administrator privileges, which it asks nobody for.
//
// Start runs it in this process, and the command cmd/bored in one of its own. Either is driven by the configuration file,
// which a reload reads again with those it names, and, where the configuration serves them, by its metrics and its REST API, which
// package client asks. A program that runs it in a
// process of its own is asked to reload by package reload.
// Package atomicfile writes the files both read, such as the configuration.
//
// The configuration file is a config.Config, which package config has other programs read and compose, and Validate checks.
//
// This package, config, client, reload and atomicfile are the ones for other programs. Those below internal are the features of the configuration, each a
// package that knows no other one, what they share, package sections, which checks them as a whole, and package engine,
// which has them run together. The tests of this package check that.
package bored
