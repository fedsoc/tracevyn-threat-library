import Foundation

/// What no threat list may block, whoever signed it and whatever a source says.
///
/// These lists are part of the app. Only a new version of the app changes them: a list that could be updated like the
/// threat library would protect nothing if the library's key were stolen. The builder of the library uses the same
/// names, so that such entries don't get into a pack in the first place.
public enum NeverBlock {
    /// These and everything under them: sites people can't do without, and where a wrong block does real harm.
    /// Sorted, lower case.
    public static let protectedNames: [String] = [
        "aaplimg.com", "adobe.com", "airbnb.com", "akamai.com", "amazon.ca", "amazon.co.jp", "amazon.co.uk", "amazon.com", "amazon.de", "amazon.fr",
        "amazon.in", "americanexpress.com", "anthropic.com", "anz.com", "aol.com", "apple-cloudkit.com", "apple.com", "apple.news", "att.com",
        "bankofamerica.com", "barclays.co.uk", "bestbuy.com", "bing.com", "bitwarden.com", "bnpparibas.com", "booking.com", "capitalone.com",
        "cash.app", "cdn-apple.com", "chase.com", "citi.com", "claude.ai", "cloudflare-dns.com", "cloudflare.com", "coinbase.com", "commbank.com.au",
        "dashlane.com", "deutsche-bank.de", "dhl.com", "digicert.com", "discord.com", "discover.com", "dns.google", "dropbox.com", "duo.com",
        "ebay.com", "etsy.com", "europa.eu", "facebook.com", "fastly.com", "fastmail.com", "fbcdn.net", "fedex.com", "fidelity.com", "firefox.com",
        "gc.ca", "github.com", "githubusercontent.com", "gmail.com", "gmx.com", "google.com", "googleapis.com", "googlevideo.com", "gov", "gov.au",
        "gov.uk", "gstatic.com", "hotmail.com", "hsbc.com", "iana.org", "icann.org", "icloud-content.com", "icloud.com", "ing.com", "instagram.com",
        "jsdelivr.net", "lastpass.com", "letsencrypt.org", "line.me", "linkedin.com", "live.com", "lloydsbank.com", "mac.com", "mail.com",
        "mastercard.com", "me.com", "messenger.com", "microsoft.com", "microsoftonline.com", "mil", "mozilla.org", "msn.com", "mzstatic.com",
        "nab.com.au", "natwest.com", "netflix.com", "nextdns.io", "office.com", "office365.com", "okta.com", "1password.com", "openai.com",
        "opendns.com", "outlook.com", "paypal.com", "pinterest.com", "proton.me", "protonmail.com", "quad9.net", "rbc.com", "reddit.com",
        "revolut.com", "royalmail.com", "salesforce.com", "santander.com", "schwab.com", "scotiabank.com", "shopify.com", "signal.org", "skype.com",
        "slack.com", "snapchat.com", "spotify.com", "stripe.com", "t-mobile.com", "target.com", "td.com", "telegram.org", "tiktok.com", "twitch.tv",
        "twitter.com", "uber.com", "ups.com", "usbank.com", "usps.com", "vanguard.com", "venmo.com", "verizon.com", "visa.com", "visualstudio.com",
        "walmart.com", "wechat.com", "wellsfargo.com", "westpac.com.au", "whatsapp.com", "whatsapp.net", "wikimedia.org", "wikipedia.org",
        "windows.com", "wise.com", "x.com", "yahoo.com", "youtube.com", "ytimg.com", "zoho.com", "zoom.us",
    ].sorted()

    /// Places where strangers get their own name or page. The name itself must never be an entry, because that would
    /// block everyone there. A name under it may be: that is where one person's page lives. Sorted, lower case.
    public static let sharedNames: [String] = ([
        "000webhostapp.com", "amazonaws.com", "appspot.com", "azureedge.net", "azurefd.net", "azurewebsites.net", "backblazeb2.com", "bit.ly",
        "blob.core.windows.net", "blogspot.com", "box.com", "canva.site", "carrd.co", "cloudapp.net", "cloudfront.net", "codepen.io",
        "codesandbox.io", "core.windows.net", "cutt.ly", "ddns.net", "digitaloceanspaces.com", "discord.gg", "dropboxusercontent.com",
        "duckdns.org", "epizy.com", "firebaseapp.com", "fly.dev", "forms.gle", "framer.app", "framer.website", "github.dev", "github.io",
        "gitlab.io", "glitch.me", "godaddysites.com", "goo.gl", "googleusercontent.com", "herokuapp.com", "hopto.org", "infinityfreeapp.com",
        "is.gd", "jotform.com", "linktr.ee", "mediafire.com", "medium.com", "mega.nz", "myshopify.com", "netlify.app", "ngrok-free.app",
        "ngrok.io", "notion.site", "ondigitalocean.app", "onmicrosoft.com", "onrender.com", "ow.ly", "pages.dev", "r2.dev", "railway.app",
        "rebrand.ly", "repl.co", "replit.app", "rf.gd", "s3.amazonaws.com", "sharepoint.com", "squarespace.com", "stackblitz.io", "storage.googleapis.com", "substack.com",
        "surge.sh", "sytes.net", "t.co", "t.me", "telegra.ph", "tinyurl.com", "trycloudflare.com", "tumblr.com", "typeform.com", "vercel.app",
        "wasabisys.com", "web.app", "web.core.windows.net", "webflow.io", "weebly.com", "wetransfer.com", "windows.net", "wixsite.com",
        "wordpress.com", "workers.dev", "zapto.org",
    ] + mailServices).sorted()

    /// Links in the mails of thousands of senders go through these before they reach the site they are about. A scammer can use such a
    /// service too, and then a careless list names the address all its customers share. Checked against the services' own help pages,
    /// their communities and link scans on 2026-12-26. Shorteners for text messages are left out on purpose: scammers live there.
    private static let mailServices: [String] = [
        "acemlnb.com", "api.elasticemail.com", "app.getresponse.com", "aweber.com", "awstrack.me", "beehiiv.com", "bhclick.com",
        "cc.rs6.net", "cl.exct.net", "click.convertkit-mail.com", "click.kit-mail3.com", "click.mailersend.net", "click.mlsend.com",
        "click.mlsend2.com", "click.pstmrk.it", "clicks.aweber.com", "cmail19.com", "cmail20.com", "convertkit-mail.com",
        "ct.eu.sendgrid.net", "ct.klclick.com", "ct.sendgrid.net", "ctrk.klclick.com", "ctrk.klclick1.com", "ctrk.klclick2.com",
        "ctrk.klclick3.com", "customeriomail.com", "dripemail2.com", "e-eu.customeriomail.com", "e.customeriomail.com",
        "elasticemail.com", "emlnk.com", "en25.com", "eu.iterable.com", "eu.sendgrid.net", "eu.spgo.io", "exct.net", "getresponse.com",
        "go.pardot.com", "hubspotlinks.com", "intercom-clicks.com", "iterable.com", "kit-mail3.com", "klclick.com", "klclick1.com",
        "klclick2.com", "klclick3.com", "link.mail.beehiiv.com", "links.eu.iterable.com", "links.iterable.com", "list-manage.com",
        "mail.beehiiv.com", "mailersend.net", "maillist-manage.net", "mandrillapp.com", "mjt.lu", "mlsend.com", "mlsend2.com",
        "na1.hubspotlinks.com", "pardot.com", "pstmrk.it", "r20.rs6.net", "rs6.net", "rsys1.com", "sendgrid.net", "sendibt2.com",
        "sendibt3.com", "soundestlink.com", "spgo.io", "t.dripemail2.com", "t.en25.com", "trk.klclick.com", "trk.klclick3.com",
    ]
        // One name for each data center.
        + (1...30).map { "us\($0).list-manage.com" }
        + (1...50).flatMap { ["s\($0).exct.net", "cl.s\($0).exct.net"] }
        + [
            "af-south-1", "ap-east-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-south-2", "ap-southeast-1",
            "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "ca-central-1", "ca-west-1",
            "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2", "eu-west-3", "il-central-1",
            "me-central-1", "me-south-1", "mx-central-1", "sa-east-1", "us-east-1", "us-east-2", "us-gov-east-1", "us-gov-west-1", "us-west-1", "us-west-2",
        ].flatMap { ["\($0).awstrack.me", "r.\($0).awstrack.me"] }

    private static let protected = Set(protectedNames)
    private static let shared = Set(sharedNames)
    private static let suffixes = Set(PublicSuffixData.rules.split(separator: "\n").map(String.init))

    /// True for a protected name and for everything under it, except what lies under a shared name: anyone can put a page
    /// on `storage.googleapis.com`, although the rest of `googleapis.com` is Google's own.
    public static func isProtected(_ host: String) -> Bool { isProtected(normalized: ThreatHash.withinLimit(ThreatHash.normalized(host))) }

    /// True for exactly a shared name or a public suffix such as `co.uk`, not for what is under it.
    public static func isShared(_ name: String) -> Bool { isShared(normalized: Substring(ThreatHash.normalized(name))) }

    static func isShared(normalized name: Substring) -> Bool {
        let text = String(name)
        if shared.contains(text) || suffixes.contains(text) { return true }
        // `*.ck` makes every name right under `ck` a suffix, except the ones that are listed with a `!`.
        guard let dot = name.firstIndex(of: ".") else { return false }
        return suffixes.contains("*." + name[name.index(after: dot)...]) && !suffixes.contains("!" + text)
    }

    static func isProtected(normalized host: Substring) -> Bool {
        var name = host
        while !name.isEmpty {
            if protected.contains(String(name)) { return true }
            if shared.contains(String(name)) { return false }
            guard let dot = name.firstIndex(of: ".") else { return false }
            name = name[name.index(after: dot)...]
        }
        return false
    }

    // MARK: Addresses

    /// Addresses that aren't on the internet at all, the name services many devices are set to, and Apple's own range.
    /// Blocking one of them breaks a home network or the device, and never stops an attacker.
    public static func isProtected(address: String) -> Bool { ThreatHash.address(address).map(isProtected(addressKey:)) ?? false }

    static func isProtected(addressKey key: Data) -> Bool {
        let bytes = [UInt8](key)
        guard bytes.count == 16 else { return false }
        if bytes.prefix(12).elementsEqual([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]) {
            let (a, b) = (bytes[12], bytes[13])
            let four = bytes[12...].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            return a == 0 || a == 10 || a == 127 || a >= 224 || a == 17
                || (a == 100 && (64...127).contains(b)) || (a == 169 && b == 254) || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168)
                || resolvers4.contains(four)
        }
        // Unspecified and loopback, local networks (fc00::/7, fe80::/10) and multicast.
        if bytes.dropLast().allSatisfy({ $0 == 0 }) && bytes[15] <= 1 { return true }
        if bytes[0] & 0xFE == 0xFC || (bytes[0] == 0xFE && bytes[1] & 0xC0 == 0x80) || bytes[0] == 0xFF { return true }
        return resolvers6.contains(key)
    }

    /// 1.1.1.1 and 1.0.0.1, 8.8.8.8 and 8.8.4.4, 9.9.9.9 and 149.112.112.112, 208.67.222.222 and 208.67.220.220.
    private static let resolvers4: Set<UInt32> = [0x0101_0101, 0x0100_0001, 0x0808_0808, 0x0808_0404, 0x0909_0909, 0x9570_7070, 0xD043_DEDE, 0xD043_DCDC]
    private static let resolvers6 = Set(
        ["2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9"]
            .compactMap(ThreatHash.address)
    )
}
