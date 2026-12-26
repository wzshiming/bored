package config

import "time"

// Default is a configuration that runs nothing yet, with the default of each setting that has one of its own written out: a
// program adds its proxies and ways to it, and changes or adds to what is there, as the rules of the captures. Each call
// returns another one.
//
// What is left empty in a file means the same, so that a file need not have any of it. Left unset
// here are the switches; what the system tells, as the name of the TUN and the backend of TPROXY; and what differs once it
// is written: ssh_config.file, as a named file must exist where ~/.ssh/config may be missing, and udp.mode, which then
// goes for the clients of SOCKS5 as well.
func Default() *Config {
	return &Config{
		TUN: TUN{
			Addresses: []string{"198.18.0.1/30", "fd00:6a77:7761::1/64"},
			// The packets of the TUN never leave this machine, so large ones cost the network nothing, and each of them
			// carries more: TCP is several times as fast as with 1500 on Windows and macOS.
			MTU: 9000,
			// What the system routes into the TUN is captured, and what is let through here is kept out of its routes: the
			// reserved blocks, which hold the private networks and those of overlay networks as Tailscale, the machine itself
			// and no_proxy. No rule captures the DNS queries to a server of these, as a router on the LAN: a rule of port 53
			// before the pass may match any destination, so the TUN would route every one. TPROXY beside it captures them.
			Rules: []string{
				"->@fake_ip",
				"pass->@reserved,@local,@no_proxy",
				"tcp",
				"udp",
			},
			// It took less CPU and memory than gvisor on every system in the Transparent proxy benchmarks, at about the
			// throughput of it, but for a single TCP upload on Windows, which gvisor moved about twice as fast.
			Stack: StackSystem,
		},
		TPROXY: TPROXY{
			Rules: []string{
				// Beside the TUN, what the system routes into it comes from its addresses and is left to it, which is faster.
				// The rest, of a socket bound to another interface and the DNS queries to a server on the LAN or this machine,
				// comes from others and is captured here. Without the TUN the rule matches nothing.
				"pass<-@tun_addresses",
				"->@fake_ip",
				"udp->53",
				"tcp->53",
				// The UDP a machine needs on its local network, DHCP, NetBIOS, SSDP and mDNS, goes to reserved addresses.
				"pass->@reserved,@local,@no_proxy",
				// Refused at the first packet, a client falls back to the other family at once. With both families on the rule
				// matches nothing.
				"reject->@ip_off",
				"tcp",
				"udp",
			},
		},
		UDP: UDP{Idle: Duration(time.Minute)},
		DNS: DNS{FakeIP: FakeIP{
			// Blocks reserved for benchmarking and private networks, next to the addresses of the TUN.
			Ranges: []string{"198.19.0.0/16", "fd00:6a77:7761:1::/64"},
			// The domains of local networks, of the checks of Windows that the network reaches the Internet, which asks an
			// address of dns.msftncsi.com, of the time servers, and of the hosts of Tailscale's MagicDNS.
			Filter: []string{
				"*.lan",
				"*.local",
				"*.localdomain",
				"*.localhost",
				"*.home.arpa",
				"*.internal",
				"*.msftncsi.com",
				"*.msftconnecttest.com",
				"*.ntp.org",
				"time.*.com",
				"*.ts.net",
			},
		}},
		GeoIP:    GeoIP{Country: "sapics-geolite2-country", ASN: "sapics-origin-asn"},
		Download: Download{Interval: Duration(24 * time.Hour)},
	}
}
