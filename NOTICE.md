# Sources and licences

The entries were changed: names were turned into hashes, duplicates merged, and entries that could block harmless sites left out. None of the sources endorses this library or the app that uses it.

## `core.pack`

Licence: each source's own licence.

| Source | Licence |
| --- | --- |
| [CERT Polska](https://cert.pl/en/warning-list/) | Any purpose, including commercial, [its page](https://cert.pl/en/warning-list/) |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | MIT, [licences/phishing-database.txt](licences/phishing-database.txt) |
| [PhishDestroy](https://github.com/phishdestroy/destroylist) | MIT, [licences/phishdestroy.txt](licences/phishdestroy.txt) |
| [polkadot-js phishing](https://github.com/polkadot-js/phishing) | Apache-2.0, [licences/polkadot-js.txt](licences/polkadot-js.txt) |
| [durablenapkin scamblocklist](https://github.com/durablenapkin/scamblocklist) | MIT, [licences/durablenapkin.txt](licences/durablenapkin.txt) |
| [ESET Research](https://github.com/eset/malware-ioc) | BSD-2-Clause, [licences/eset.txt](licences/eset.txt) |
| [Moonlock Lab](https://github.com/MacPaw/moonlock-lab-ioc) | CC-BY-4.0, [its page](https://raw.githubusercontent.com/MacPaw/moonlock-lab-ioc/main/README.md) |
| [Mobile Verification Toolkit](https://github.com/mvt-project/mvt-indicators) | MIT, [licences/mvt.txt](licences/mvt.txt) |
| [Echap](https://github.com/AssoEchap/stalkerware-indicators) | CC-BY-4.0, [its page](https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/README.md) |
| [LOLRMM](https://lolrmm.io/) | Apache-2.0, [licences/lolrmm.txt](licences/lolrmm.txt) |

## `gpl.pack`

Licence: GPL 3.0, see [LICENSE](LICENSE).

| Source | Licence |
| --- | --- |
| [jarelllama Scam Blocklist](https://github.com/jarelllama/Scam-Blocklist) | GPL-3.0, [licences/jarelllama.txt](licences/jarelllama.txt) |
| [ScamSniffer](https://github.com/scamsniffer/scam-database) | GPL-3.0, [licences/scamsniffer.txt](licences/scamsniffer.txt) |
| [uBlock Origin Badware risks](https://github.com/uBlockOrigin/uAssets) | GPL-3.0, [licences/ublock-badware.txt](licences/ublock-badware.txt) |

## `amnesty.pack`

Licence: CC BY, as Amnesty International publishes it.

| Source | Licence |
| --- | --- |
| [Amnesty International Security Lab](https://github.com/AmnestyTech/investigations) | CC-BY, [its page](https://raw.githubusercontent.com/AmnestyTech/investigations/master/README.md) |

## Used while building

| Source | Licence | Use |
| --- | --- | --- |
| [Public Suffix List](https://publicsuffix.org/) | MPL 2.0 | Tells a registered name from a shared one. Part of it is in `PublicSuffixData.swift` |
| [Majestic Million](https://majestic.com/reports/majestic-million) | CC BY 3.0 | The most linked sites. `core.pack` holds hashes of the first 100,000 |

The builder's own code is under GPL 3.0. `PublicSuffixData.swift` stays under MPL 2.0.
