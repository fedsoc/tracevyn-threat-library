# Tracevyn threat library

Lists of dangerous sites, addresses and programs, put together once a day from open sources for the Tracevyn security app. Everything the app gets from here is in this repository's releases, and everything that decides what gets in is in this repository.

## What is published

Three signed files, because their sources have different licences:

| File | Licence | What |
| --- | --- | --- |
| `core.pack` | Credit to each source, see [NOTICE.md](NOTICE.md) | Phishing and scam sites, Mac malware, spyware, stalkerware, remote-control tools (as a warning) |
| `gpl.pack` | GPL 3.0 | More scam sites |
| `amnesty.pack` | CC BY | Spyware found by Amnesty International's Security Lab |

They hold hashes, not names. The format is described at the top of [ThreatPackFormat.swift](Sources/LibraryBuilder/ThreatPackFormat.swift).

## What keeps mistakes out

- Sites people can't do without, and names that thousands share, are never listed ([NeverBlock.swift](Sources/LibraryBuilder/NeverBlock.swift)). The app has the same list built in.
- The 10,000 most linked sites are left out. For the 250,000 most linked ones, two sources have to agree.
- A source is skipped if its size, its format or its licence changed unexpectedly, or if it lists several sites that must never be blocked. Its last good entries stay for up to 7 days.
- If a pack would change by more than 40%, nothing is published until a person has looked.

[status.json](status.json) says what the last run did, including which popular sites were left out.

## A site is listed by mistake

Open an issue with its name. Please report it to the source as well: the app shows which one lists it.

## Running it

```bash
swift run threat-library fetch . downloads
```

```bash
THREAT_LIBRARY_KEY_FILE=my.key swift run threat-library build . downloads last out
```

No malware is downloaded, only lists of names and hashes.
