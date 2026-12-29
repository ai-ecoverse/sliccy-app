# Sliccy Browser for Mac

Sliccy offers Sliccy Browser, the WebKit browser built from `ai-ecoverse/sliccy-browser`
(`ai.sliccy.browser`), to the programs on this Mac, such as playwright-cli and
curlwright, as a Chrome started with `--remote-debugging-port` would be offered. The
browser opens no port of its own: it dials Sliccy, and Sliccy serves it on loopback.

## The link

| | |
| --- | --- |
| App group | `S8LB56P782.ai.sliccy`, in both apps' entitlements |
| Socket | `cdp.sock` in the group's container, which Sliccy listens on |
| Browser | must run as this user and meet `anchor apple generic and identifier "ai.sliccy.browser" and (certificate leaf[subject.OU] = "S8LB56P782" or (certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists or certificate leaf[field.1.2.840.113635.100.6.1.9] exists) and entitlement["com.apple.developer.team-identifier"] = "S8LB56P782")` |
| Sliccy | the browser checks it meets `anchor apple generic and certificate leaf[subject.OU] = "S8LB56P782" and identifier "ai.sliccy.mac"` |

Each side checks the other from the connection's audit token before it reads or
writes a line. The Browser row's three certificate cases are our team's signature,
TestFlight and the App Store; Apple signs the last two, so those must also name our team
in their entitlements. When Sliccy refuses a connection while no browser is
connected, Settings › General › Sliccy Browser says so until a browser is accepted or
the link is turned off. Sliccy posts the distributed notification
`ai.sliccy.mac.devtools-link.listening` when it starts listening, so a waiting browser
dials at once; otherwise the browser retries, from one second up to 30. A browser
that connects replaces the one before it. Only release builds get the app group, so
development builds show the setting but can't turn it on.

One JSON object goes per line, as Swift encodes an enum with associated values.
The browser's `Documentation/Architecture/DevToolsPort.md` is the other half of this
table, and `BrowserLinkTests` checks the spelling.

| From | Line |
| --- | --- |
| Browser, first | `{"hello":{"version":1,"product":"Crest (WebKit)","userAgent":"Crest","protocolVersion":"1.3"}}` |
| Sliccy | `{"open":{"channel":1}}`, `{"message":{"channel":1,"text":"…"}}`, `{"close":{"channel":1}}` |
| Browser | `{"message":{"channel":1,"text":"…"}}`, `{"closed":{"channel":1}}` |

A `text` is one DevTools protocol message. Channel 0 is Sliccy's own, which reads
`Target.getTargets` for `/json/list`. Sliccy hangs up on a revision other than 1 or a
line that doesn't decode.

## The endpoint

While a browser is connected, Sliccy serves on a free port of `127.0.0.1`:

- `/json/version` and `/json/list`, as Chrome does, from the browser's hello and its
  pages;
- the browser socket, `/devtools/browser/<token>`, with a token made each launch. Each
  client is one channel; the browser takes 32 at once.

Requests must name this Mac as their `Host`, against DNS rebinding, and carry no
`Origin`, so web pages get nothing. Any program on this Mac can read the token from
`/json/version`, as from a Chrome with remote debugging: turning the setting off in
Settings › General › Sliccy Browser closes the socket and the endpoint.

The endpoint is registered as `DevToolsActivePort` in
`~/Library/Application Support/slicc/seven-profiles/sliccy-browser/`, the port and the
socket's path, only while a browser is connected; Sliccy removes it when the browser
goes or Sliccy quits, and a copy that finds the socket taken by another leaves it alone. `slicc browsers` and playwright-cli
read it from there and check that the endpoint still answers for that path, so
`playwright-cli tab-list` finds the browser with no `--cdp`. No Chrome runs in that
folder, and Sliccy's profile menus leave it out.

The browser's emulation of the protocol has WebKit's limits (input arrives as DOM
events, only the main frame is driven, no response bodies); its product name says
`WebKit`, which playwright-cli reads to leave out what it can't do.
