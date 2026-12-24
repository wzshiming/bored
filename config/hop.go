package config

// Hop is a server gone through, as a list: the URL of a proxy server, as socks5://hk.example:1080, or the name of one of
// servers; or more of them, which the hop balances.
//
//	servers:
//	- name: hk
//	  urls: ["socks5://hk.example:1080"]
//	- name: jp
//	  urls: ["ssh://user@jp.example:22"]
//	- name: overseas
//	  urls: [hk, jp, "socks5://sg.example:1080"]
//	ways:
//	- name: default
//	  hops:
//	  - [overseas]
//	  - ["socks5://gate.example:1080"]
//
// The urls of a server are one as well: a name in it stands for the URLs of that server. Each URL is taken once.
type Hop []string
