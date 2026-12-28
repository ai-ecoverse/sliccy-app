# Tab sharing with Sliccy Browser

Sliccy shares tabs with Sliccy Browser, the iPhone, iPad and Apple Vision Pro app
built from `ai-ecoverse/Crest` (`Fork/Sliccy`), through iCloud. Each device publishes
its own tabs and reads everyone else's. A device can also send one tab to another.

## What Sliccy shares

Sliccy shares only the tabs it lists for its live instances, the ones in an
instance's **Browser tabs** section. These come from `playwright-cli tab-list`.
It never shares other tabs in the browsers it can reach. Sliccy lists each ready
instance's tabs about once a minute so the shared list stays current.

playwright-cli redacts query values. So Sliccy resolves each listed tab to the full
address its browser reports for that target in `/json/list` at the same loopback
CDP endpoint. A tab is shared only when that address has the listed tab's scheme,
host, port and path. If the endpoint doesn't report the full address, for example
a bridge that reports only the origin, the tab is left out. Only `http` and `https`
addresses without credentials are shared. Addresses are resolved again on every pass,
every 15 seconds, since the redacted listing stays the same when only a query
changes. An unchanged record isn't written to iCloud again.

Each instance is one group, named as the sidebar names it. Sharing is on by default
and can be turned off in Settings → General → Tabs. Turning it off deletes this
Mac's record from iCloud. Quitting keeps the record, as the tabs stay open in their
browsers.

Sliccy Browser shares the web tabs of every Space that isn't locked, one group per
Space, with addresses cleaned by its Super Copy rules.

## Where the records live

| | |
| --- | --- |
| Container | `iCloud.ai.sliccy.browser`, production environment |
| Database | private |
| Zone | `SliccyTabs` |

Crest syncs Spaces through the `CrestPrivate` zone of the same container. Neither
app reads or writes the other's zone. Crest's sync engine fetches only its own zone
and ignores records and zone deletions from others.

Sliccy needs these entitlements: `com.apple.developer.icloud-container-identifiers`
listing `iCloud.ai.sliccy.browser`, `com.apple.developer.icloud-services` =
`CloudKit`, `com.apple.developer.icloud-container-environment` = `Production`, and
`com.apple.developer.aps-environment` = `production`. Signing adds them only when
the Developer ID profile authorizes them (see [BUILDING.md](BUILDING.md)). Other
builds don't share tabs.

## Records

Plain fields carry only what places a record. Names, titles and addresses are
encrypted values. Every record has `schemaVersion` (Int64, now `1`). A reader skips
records with a newer schema than it knows, and records it can't decode.

### `SliccyDevice`, one per device

Record name `device:<id>`, where `<id>` is the device's lowercase UUID. Each device
generates its UUID once and keeps it in its defaults (`sliccy.tabs.deviceId`).

| Field | Type | |
| --- | --- | --- |
| `schemaVersion` | Int64 | `1` |
| `platform` | String | `mac`, `mac-browser`, `ios` or `visionos` |
| `modifiedAt` | Date | when the device last wrote it |
| `payload` | encrypted Bytes | UTF-8 JSON, below |

```json
{
  "name": "Lars’s MacBook Pro",
  "groups": [
    {
      "id": "<instance or Space UUID>",
      "name": "seven",
      "tabs": [
        {"id": "<tab id on that device>", "url": "https://…", "title": "…", "active": true}
      ]
    }
  ]
}
```

`active` appears only when true. Limits: 64 groups, 500 tabs in all, 8 KiB per
address, 512 bytes per title, 256 bytes per name, 128 bytes per id, and 512 KiB for
the whole payload's JSON. A writer keeps the first tabs that fit and leaves the rest
out. Readers accept payloads up to 1 MiB, enforce the other limits, and drop tabs
whose address isn't `http` or `https`.

Only the device itself writes its record, so a write replaces the server's copy. If
sharing is turned off before sync has started, the deletion waits and is sent when
it starts.
An unchanged record is written again once a day. Readers hide devices that haven't
written for 30 days, and records dated more than five minutes in the future.
When a `mac-browser` and a `mac` record have the same computer name, readers pair them
as one Mac: its plain name means Sliccy Browser, and Sliccy follows directly below as
`SLICC on <Mac name>`.

### `SliccyTabRequest`, one per tab sent

Record name `request:<id>`, a new lowercase UUID for each request.

| Field | Type | |
| --- | --- | --- |
| `schemaVersion` | Int64 | `1` |
| `targetDevice` | String | the device that should open it |
| `sourceDevice` | String | the device that sent it |
| `createdAt` | Date | |
| `payload` | encrypted Bytes | `{"url": "https://…", "title": "…", "group": "<group id or null>", "from": "<sender's name>"}` |

A sender keeps a request only until iCloud saved it; from then on it belongs to the
target, and rebuilding the zone after an account change or the zone's deletion
never sends it again. The target device opens the address once, and deletes the record only after the tab
opened. It opens in the named group's instance or Space when that is available, and
otherwise in an attached browser where web links go. On the Mac, a tab sent while no
SLICC browser is ready never starts one: the request stays in iCloud, the failure is
reported once, and Sliccy tries again every 15 seconds. Any device deletes a request
older than seven days without opening it. Only `http` and `https` addresses are opened.

## Sync

The Mac runs `CKSyncEngine` over the zone. It keeps no state between launches: each
launch fetches the whole zone and publishes again. The Mac's name is looked up
(`SCDynamicStoreCopyComputerName`) off the main thread when sharing starts. It registers for remote
notifications and also fetches every five minutes.

Sliccy Browser fetches the zone with `CKFetchRecordZoneChangesOperation` and saves
with the `changedKeys` policy. It does this when it comes to the front, every 30
seconds while it is there, and when the tab list is shown. A second sync engine in
Crest's process would compete with Crest's own.
