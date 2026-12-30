# dnsnft

Fills nftables sets with the addresses from DNS answers.

It reads DNS replies from an NFQUEUE, picks out the ones for configured domains
and adds every A and AAAA address to a named set with a timeout. Rules that
match `ip daddr @<set_name>` then work for whatever the name currently resolves to,
including names behind CDNs that hand out a different address every few
minutes.

Nothing is blocked or rewritten by the daemon. Every queued packet is accepted;
the sets are the only thing it touches.

## Requirements

- Linux with `nfnetlink_queue` and the nftables `queue` statement
  (`CONFIG_NETFILTER_NETLINK_QUEUE`, `CONFIG_NFT_QUEUE`)
- CAP_NET_ADMIN. The systemd unit gets it as an ambient capability and runs
  unprivileged; started by hand it wants root.
- Go 1.27 to build

## Setting it up

### 1. Sets

The sets have to exist before the daemon starts, and they need `flags timeout`,
because every element is added with one. Key type must be `ipv4_addr` or
`ipv6_addr` to match the column it is listed in.

```
table inet filter {
    set allow4 { type ipv4_addr; flags timeout; }
    set allow6 { type ipv6_addr; flags timeout; }
}
```

### 2. A rule that queues DNS replies

```
meta l4proto { tcp, udp } th sport 53 ct direction reply queue flags bypass to 0
```

The hook decides which replies you see, and this is the easiest thing to get
wrong:

| Whose lookups                                           | Hook to put the rule in |
|---------------------------------------------------------|-------------------------|
| The router's own, sent to an upstream resolver          | `input`                 |
| Answered by a resolver running on this host             | `output`                |
| Clients behind the router, querying an outside resolver | `forward`               |

Use more than one chain if more than one applies. If the replies come from a
resolver on the same host, add `iifname != "lo"` to the input rule so they are
not processed twice.

`flags bypass` matters: without it, packets are dropped when the daemon is not
running.

### 3. The domain list

`/etc/dnsnft/domains.conf`, one entry per line:

```
# domain            [ipv4-set  [ipv6-set]]
example.com                             # this name only
*.cdn.example.com                       # the name and everything under it
ex*.example.com                         # ex.example.com, ex1.example.com, ...
*.api*.example.org                      # api2.example.org and everything under it
*.internal.test     int4      int6      # into sets of its own
legacy.example.org  allow4    -         # IPv4 only
```

Without sets on the line the defaults from `-4` and `-6` are used. `-` leaves
that family out. Names are case insensitive and a trailing dot is fine. The
list is read at startup and on SIGHUP; if a reload fails the old list stays in
place.

A `*` inside a label, as in `ex*.example.com`, stands for any run of
characters in that one label, including none. It never matches a dot, so
`ex*.example.com` matches `ex1.example.com` but not `a.ex1.example.com` or
`ex1.sub.example.com`; put `*.` in front of the pattern to take in the names
under it as well. A label can hold more than one star (`a*b*c.example.com`),
and any label of the name can have them, but a label made only of stars is
refused: `*` on its own is only allowed as the leading `*.`. When more than one
entry fits a name, plain names win over patterns and the first matching pattern
in the file wins over later ones. For `-C`, the zone of a pattern is the name
it matched, so a CNAME from `ex1.example.com` may point under
`ex1.example.com`, not elsewhere under `example.com`.

### 4. Running it

```
dnsnft -d /etc/dnsnft/domains.conf -q 0 -F inet -t filter -4 allow4 -6 allow6
```

From the .deb, options other than `-d` go in `/etc/default/dnsnft`:

```
DNSNFT_OPTS="-q 0 -F inet -t filter -4 allow4 -6 allow6"
```

Then `systemctl enable --now dnsnft`, and `systemctl reload dnsnft` after
editing the domain list. The unit runs as a dynamic user with CAP_NET_ADMIN and
netlink as its only address family, so the daemon cannot open network sockets
unless sharing is set up (see below).

## Options

| Flag                | Default  | Meaning                                               |
|---------------------|----------|-------------------------------------------------------|
| `-d FILE`           | required | domain list                                           |
| `-q N`              | 0        | queue number, must match the rule                     |
| `-F FAMILY`         | inet     | family of the table holding the sets                  |
| `-t NAME`           | filter   | table holding the sets                                |
| `-4 SET` / `-6 SET` | none     | sets used for entries that name none                  |
| `-g DURATION`       | 48h      | added to the TTL to get the element timeout           |
| `-M DURATION`       | 24h      | longest TTL taken from an answer, before `-g`         |
| `-C`                | true     | only follow CNAMEs that stay under the matched domain |
| `-S N`              | 100      | ignore replies carrying more than this many answers   |
| `-X CIDR[,CIDR]`    | bogons   | addresses to refuse, repeatable                       |
| `-A CIDR[,CIDR]`    | none     | exceptions to `-X`, repeatable                        |
| `-G GROUP`          | none     | share addresses through this IPv4 multicast group     |
| `-I IFACE`          | none     | interface for the group, required with `-G`           |
| `-P ADDR[,ADDR]`    | none     | share addresses with these IPv4 peers, repeatable     |
| `-p PORT`           | 3790     | UDP port for sharing                                  |
| `-K FILE`           | none     | key for sharing, required with `-G` and `-P`          |
| `-s FILE`           | none     | keep learned addresses in this file (see below)       |
| `-n`                | off      | log what would be added, change nothing               |
| `-v`                | off      | log every packet, including the ones ignored and why  |

## Timeouts

An element's timeout is `min(TTL, -M) + -g`, at least one second.

The grace period exists because a client keeps using an address long after the
TTL expires: browsers and connection pools hold onto it, and a long-lived
connection outlives the record entirely. With the defaults an address stays
allowed for about two days after it was last seen in an answer. Every new
answer refreshes the timeout, so an address in daily use never expires. `-M`
keeps a resolver handing out week-long TTLs from pinning an address for that
long.

Refreshing is done by deleting and re-adding the element in a single batch,
which is why the sets need `flags timeout` rather than fixed entries.

## What gets picked up

A reply is used when it is a response to a single IN-class question with a
NOERROR rcode, and the question name matches an entry in the list. Addresses
are taken from A and AAAA records belonging to the question name or to a CNAME
it leads to. Records for anything else in the answer are skipped, so a reply
cannot add addresses for a name you did not ask about.

CNAMEs are followed only while they stay under the matched domain (for a
pattern like `ex*.example.com`, the name the pattern matched). A name in
the list pointing at a CDN outside it stops there, and the skipped target is
logged. Pass `-C=false` where that is normal, as it is for most CDN-backed
names, and the chain is then followed wherever it leads.

A reply carrying more than `-S` answers is ignored whole. That caps both the
work one packet can cause and the number of addresses a single answer can push
into a set.

## Addresses that are refused

Answers pointing into private or otherwise bogus space are dropped and logged,
so a reply cannot put `127.0.0.1` or an RFC 1918 address into a set that
firewall rules trust. The default list covers the usual bogons: `0.0.0.0/8`,
`10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
`192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`,
`198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`,
`240.0.0.0/4`, `::/128`, `::1/128`, `64:ff9b::/96`, `100::/64`, `2001:db8::/32`,
`2002::/16`, `fc00::/7`, `fe80::/10` and `ff00::/8`.

`-X` replaces that list, `-A` carves exceptions out of it. For an internal name
that legitimately resolves into private space:

```
DNSNFT_OPTS="... -A 10.20.0.0/16"
```

## Keeping addresses across reboots

Restarting the daemon leaves the sets alone, but a reboot or a table that is
deleted and loaded anew empties them, and clients that still have the DNS answer
cached are blocked until they ask again. `-s` keeps the learned addresses in a
file:

```
DNSNFT_OPTS="... -s state"
```

A name without a slash is placed in the unit's state directory, so this is
`/var/lib/dnsnft/state`.

- The file is written when the daemon stops and, if something changed, once a
  minute. A crash or a power cut loses at most the last minute.
- At a start the addresses go back into the sets with the time they have left.
  Time spent switched off counts. The domain list, `-X`, `-A`, `-M` and `-g` of
  now apply, so what they no longer allow is not restored.
- While the daemon runs it looks at the sets every ten seconds and puts back
  what is missing. An element removed with `nft delete element` therefore
  returns: refuse it with `-X` or take the name off the list instead.
- Addresses that were already in a set when `-s` was first used are saved from
  the next lookup on, as their names are not known before.

To forget everything, stop the daemon, delete the file, flush the sets and start
the daemon again. With sharing, the peers will still send what they know.

On VyOS the file survives reboots but not an image upgrade, which only takes
`/config` along. Copy it into the new image before booting it:

```
new=/lib/live/mount/persistence/boot/IMAGE/rw/var/lib/private
sudo install -d -m 0700 $new && sudo cp -a /var/lib/private/dnsnft $new/
```

## Sharing addresses between routers

A daemon only sees the replies that pass through its own router. When a lookup
and the connection that follows it take different routers, or when a standby
router takes over, the set on the second router lacks the address. Instances can
tell each other what they learn. This is off unless `-G` or `-P` is given.

Create a key once and put the same one on every router:

```
openssl rand -hex 32 > /etc/dnsnft/share.key
chmod 600 /etc/dnsnft/share.key
```

The systemd unit blocks IP traffic, so copy
`/usr/share/doc/dnsnft/examples/sharing.conf` to
`/etc/systemd/system/dnsnft.service.d/`, set the addresses in it and run
`systemctl daemon-reload`. Then add the options and restart the daemon:

```
DNSNFT_OPTS="... -G 239.1.2.3 -I eth1 -K share.key"
```

`-K` without a slash names a systemd credential, which is how the drop-in passes
the key. Started by hand, give the path of the file.

Multicast is sent with a TTL of 1, so all routers have to be on one network. If
multicast does not get through, list the routers with `-P` instead. The list can
be the same everywhere, as a daemon ignores its own messages. `-G` and `-P` can
be used together. The firewall has to allow the UDP port in and out.

How it behaves:

- An address is sent to the peers before the DNS reply is released. The daemon
  does not wait for them, so a very fast client can still be first; its
  connection then succeeds when it retries.
- A peer looks the name up in its own domain list, fills its own sets and applies
  its own `-X`, `-A`, `-M` and `-g`. Names it does not list are ignored. `-C` and
  `-S` are only applied by the router that saw the reply.
- What was received is not announced again.
- A starting daemon asks for everything the others know. Each daemon also repeats
  what it saw itself once a minute, which makes up for lost messages.
- After three minutes without any message the daemon joins the multicast group
  again and asks for everything. Switches with IGMP snooping stop forwarding a
  group after a few minutes if nothing on the network sends IGMP queries. Better
  enable a querier there, or use `-P`: between two joins messages still get lost.
- Messages are signed with HMAC-SHA256 but not encrypted: the names can be read
  on that network. Messages more than 30 seconds old are refused, so the clocks
  have to be in sync.
- Anyone with the key can open the firewall for any address under a listed name.
  Use a separate key for every group of routers.

At startup it logs `sharing addresses on UDP port 3790 with ...`, and later
`sharing: first message from 192.0.2.1` once for every instance it hears.
Messages with a wrong key or time are logged at most once a minute. `-v` shows
the traffic:

```
sharing: sent "add" with 2 addresses (201 bytes) to 239.1.2.3 on eth1
sharing: received "add" with 1 addresses (172 bytes) from 192.0.2.1
www.example.com -> 93.184.216.34 (set allow4, 48h5m0s) shared by 192.0.2.1: new
```

A received address is `new`, `extended` (it now stays longer), `already known`
(nothing to do, normal for the repeats) or `was missing from the set, put back`.
If one router logs `sent` and another never logs `received`, the message did not
reach that daemon. `tcpdump` can still show it there: it sees packets before the
firewall, the unit's `IPAddressAllow=` and the socket do.

## Checking it works

Run with `-v` and make a lookup for a name in the list:

```
listening on queue 0 (netlink port 2745363674, network namespace net:[4026531833])
www.example.com -> 93.184.216.34 (set allow4, 48h5m0s)
```

`nft list set inet filter allow4` should then show the address with a timeout.

Refused addresses, CNAMEs left unfollowed and packets that are not DNS replies
are logged without `-v`. `-v` adds a line for every packet, including the ones
that decoded but changed nothing, which is the quickest way to tell "no replies
arrive" from "replies arrive and are rejected".

If nothing arrives at all, `cat /proc/net/netfilter/nfnetlink_queue` answers
most of it. The columns are queue number, netlink port of the bound process,
packets waiting for a verdict, copy mode, copy range, packets dropped because
the queue was full, packets that could not be delivered, and packets queued in
total.

| What you see | Cause |
| --- | --- |
| No line at all | Nothing is bound in this namespace: the daemon is not running, or it runs in another namespace than the rules. The namespace it logs at startup should match `readlink /proc/self/ns/net`. |
| Total queued stays 0 | The rule never matches. Usually the wrong hook, or a queue number that differs from `-q`. |
| Total grows, nothing in the log | Check that the log you are reading belongs to the running instance. |
| `nfqueue: Could not parse message` | The library rejected a queued packet. It only understands IPv4 and IPv6 hooks, so a `queue` rule in a bridge or arp family chain will never work. Move the rule to an `ip`, `ip6` or `inet` chain. |
| The last two columns growing | The daemon is not keeping up, or its netlink receive buffer is too small. |

## Building

```
go build          # binary in the working directory
go test ./...     # unit tests, no root or kernel needed
go test -race ./...
go test -run xxx -fuzz FuzzHandlePacket    # optional, feeds junk to the parser
```

Pushes build and test both architectures through `.github/workflows/test.yaml`.
Tagging `v*` builds amd64 and arm64 binaries and .deb packages through
`release.yaml`. The package installs the binary, `/etc/dnsnft/domains.conf`,
`/etc/default/dnsnft` and a systemd unit.

## Notes

DNS over TCP works, including answers split across segments, but the daemon has
to see the connection open. Replies on a TCP connection that was already
established when it started are ignored until the connection is replaced. This
matters mostly with DNSSEC, where large answers fall back to TCP more often.

Encrypted DNS is out of reach by definition. If the resolver uses DoT or DoH
there is nothing on port 53 to read.

The daemon trusts the replies it is shown. It does not validate DNSSEC, so
anyone able to forge a reply that reaches the queue can put an address in a set,
subject to the domain list, the CNAME rule and the refused ranges. Whether that
matters depends on what the sets are used for.

Queued packets are always accepted, and the queue is opened with fail-open, so
DNS keeps working if the daemon dies or falls behind.
