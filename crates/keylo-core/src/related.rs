//! **Related sites and known apps**: sites that share one sign-in, and phone apps whose package
//! name doesn't look like their website. Both lists are Keylo's own, kept short and curated: a
//! related site lets a login be offered somewhere it wasn't saved for, so only domains run by the
//! same company with the same account belong here.
//!
//! - Autofill ([`crate::sites`] callers on the phones, the browser extension's host) offers a login
//!   saved for one site of a group on the others, below logins saved for the site itself, and says
//!   why ("Shares a login with live.com").
//! - Search finds a login by any site of its group ("youtube" finds a Google login).
//! - An Android app's likely site comes from [`app_site`] before the guess from its package.
//!
//! Matching is by site ([`crate::sites::site_of`]): "login.live.com" is "live.com".

/// A group of sites that share one sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelatedGroup {
    /// Who runs them ("Microsoft").
    pub name: &'static str,
    /// The sites (registrable domains), the main one first.
    pub sites: &'static [&'static str],
}

/// Sites that share one account. Only the same company's sign-in on every domain listed.
pub const GROUPS: &[RelatedGroup] = &[
    RelatedGroup { name: "Google", sites: &["google.com", "youtube.com", "gmail.com"] },
    RelatedGroup {
        name: "Microsoft",
        sites: &[
            "microsoft.com",
            "live.com",
            "microsoftonline.com",
            "microsoft365.com",
            "office.com",
            "office365.com",
            "outlook.com",
            "hotmail.com",
            "xbox.com",
            "skype.com",
            "bing.com",
            "azure.com",
            "onedrive.com",
        ],
    },
    RelatedGroup { name: "Apple", sites: &["apple.com", "icloud.com", "me.com"] },
    RelatedGroup {
        name: "Amazon",
        sites: &[
            "amazon.com",
            "amazon.ca",
            "amazon.com.mx",
            "amazon.com.br",
            "amazon.co.uk",
            "amazon.de",
            "amazon.fr",
            "amazon.it",
            "amazon.es",
            "amazon.nl",
            "amazon.in",
            "amazon.co.jp",
            "amazon.com.au",
        ],
    },
    RelatedGroup { name: "eBay", sites: &["ebay.com", "ebay.ca", "ebay.co.uk", "ebay.de", "ebay.fr", "ebay.it", "ebay.es", "ebay.com.au"] },
    RelatedGroup { name: "Facebook", sites: &["facebook.com", "messenger.com"] },
    RelatedGroup { name: "X", sites: &["x.com", "twitter.com"] },
    RelatedGroup { name: "Atlassian", sites: &["atlassian.com", "atlassian.net", "bitbucket.org", "trello.com"] },
    RelatedGroup { name: "Adobe", sites: &["adobe.com", "behance.net"] },
    RelatedGroup { name: "Mozilla", sites: &["mozilla.org", "firefox.com"] },
    RelatedGroup { name: "Zoom", sites: &["zoom.us", "zoom.com"] },
    RelatedGroup { name: "Proton", sites: &["proton.me", "protonmail.com"] },
    RelatedGroup { name: "Tuta", sites: &["tuta.com", "tutanota.com"] },
    RelatedGroup { name: "Citi", sites: &["citi.com", "citibank.com", "citibankonline.com"] },
    RelatedGroup { name: "Discover", sites: &["discover.com", "discovercard.com"] },
    RelatedGroup { name: "Intuit", sites: &["intuit.com", "turbotax.com", "quickbooks.com"] },
    RelatedGroup { name: "Wise", sites: &["wise.com", "transferwise.com"] },
    RelatedGroup { name: "Verizon", sites: &["verizon.com", "verizonwireless.com"] },
    RelatedGroup { name: "AT&T", sites: &["att.com", "att.net"] },
    RelatedGroup { name: "Xfinity", sites: &["xfinity.com", "comcast.com", "comcast.net"] },
    RelatedGroup { name: "Spectrum", sites: &["spectrum.net", "spectrum.com"] },
    RelatedGroup { name: "Uber", sites: &["uber.com", "ubereats.com"] },
    RelatedGroup { name: "Expedia", sites: &["expedia.com", "hotels.com", "vrbo.com"] },
    RelatedGroup { name: "Disney", sites: &["disney.com", "disneyplus.com", "espn.com"] },
    RelatedGroup { name: "Max", sites: &["max.com", "hbomax.com"] },
    RelatedGroup { name: "PlayStation", sites: &["playstation.com", "sonyentertainmentnetwork.com"] },
    RelatedGroup { name: "Steam", sites: &["steampowered.com", "steamcommunity.com"] },
    RelatedGroup { name: "Epic Games", sites: &["epicgames.com", "unrealengine.com"] },
    RelatedGroup { name: "Battle.net", sites: &["battle.net", "blizzard.com"] },
    RelatedGroup { name: "EA", sites: &["ea.com", "origin.com"] },
    RelatedGroup { name: "Ubisoft", sites: &["ubisoft.com", "ubi.com"] },
];

/// The group a site belongs to, if any. `site` is a host or a site; it's reduced to its site first.
pub fn group_of(site: &str) -> Option<&'static RelatedGroup> {
    let site = crate::sites::site_of(site);
    GROUPS.iter().find(|g| g.sites.contains(&site.as_str()))
}

/// The other sites that share a login with `site` (not `site` itself). Empty when it has none.
pub fn related_sites(site: &str) -> Vec<&'static str> {
    let own = crate::sites::site_of(site);
    group_of(&own).map(|g| g.sites.iter().copied().filter(|s| *s != own).collect()).unwrap_or_default()
}

/// Whether two sites are different but share a login (live.com and microsoft.com). The same site
/// isn't "related": it's the same.
pub fn are_related(a: &str, b: &str) -> bool {
    let (a, b) = (crate::sites::site_of(a), crate::sites::site_of(b));
    a != b && group_of(&a).is_some_and(|g| g.sites.contains(&b.as_str()))
}

/// Android apps whose package doesn't read as their website ("com.infonow.bofa" is Bank of
/// America). A package name alone proves nothing (any app can take one), so a match from here is
/// still only a possible match to check, as the guess from the package is.
pub const APP_SITES: &[(&str, &str)] = &[
    ("com.infonow.bofa", "bankofamerica.com"),
    ("com.chase.sig.android", "chase.com"),
    ("com.wf.wellsfargomobile", "wellsfargo.com"),
    ("com.americanexpress.android.acctsvcs.us", "americanexpress.com"),
    ("com.konylabs.capitalone", "capitalone.com"),
    ("com.citi.citimobile", "citi.com"),
    ("com.discoverfinancial.mobile", "discover.com"),
    ("com.usaa.mobile.android.usaa", "usaa.com"),
    ("com.navyfederal.android", "navyfederal.org"),
    ("com.squareup.cash", "cash.app"),
    ("com.zhiliaoapp.musically", "tiktok.com"),
    ("com.ubercab", "uber.com"),
    ("com.ubercab.eats", "uber.com"),
    ("me.lyft.android", "lyft.com"),
    ("com.dd.doordash", "doordash.com"),
    ("com.southwestairlines.mobile", "southwest.com"),
    ("com.vzw.hss.myverizon", "verizon.com"),
    ("com.tmobile.pr.mytmobile", "t-mobile.com"),
    ("com.valvesoftware.android.steam.community", "steampowered.com"),
    ("com.scee.psxandroid", "playstation.com"),
    ("ch.protonmail.android", "proton.me"),
    ("com.thehomedepot", "homedepot.com"),
    ("tv.twitch.android.app", "twitch.tv"),
];

/// The site of an app on [`APP_SITES`], by its package (case ignored).
pub fn app_site(package: &str) -> Option<&'static str> {
    let p = package.trim();
    APP_SITES.iter().find(|(pkg, _)| pkg.eq_ignore_ascii_case(p)).map(|(_, site)| *site)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_site_is_a_site_and_in_one_group() {
        let mut seen = std::collections::BTreeSet::new();
        for g in GROUPS {
            assert!(g.sites.len() >= 2, "{}", g.name);
            for s in g.sites {
                assert_eq!(crate::sites::site_of(s), *s, "{s} isn't a registrable domain");
                assert!(seen.insert(*s), "{s} is in two groups");
            }
        }
        for (pkg, site) in APP_SITES {
            assert_eq!(pkg.to_ascii_lowercase(), pkg.to_string(), "{pkg}");
            assert_eq!(crate::sites::site_of(site), *site, "{site}");
        }
    }

    #[test]
    fn related_sites_share_a_login_and_nothing_else_does() {
        assert!(are_related("login.live.com", "microsoft.com"));
        assert!(are_related("www.youtube.com", "accounts.google.com"));
        assert!(are_related("icloud.com", "apple.com"));
        assert!(!are_related("google.com", "mail.google.com"), "the same site isn't related, it's the same");
        assert!(!are_related("google.com", "apple.com"));
        assert!(!are_related("evil-live.com", "microsoft.com"));
        assert!(!are_related("live.com.evil.io", "microsoft.com"));
        assert_eq!(related_sites("x.com"), vec!["twitter.com"]);
        assert!(related_sites("example.com").is_empty());
        assert_eq!(group_of("outlook.live.com").map(|g| g.name), Some("Microsoft"));
    }

    #[test]
    fn known_apps() {
        assert_eq!(app_site("com.infonow.bofa"), Some("bankofamerica.com"));
        assert_eq!(app_site(" COM.Chase.Sig.Android "), Some("chase.com"));
        assert_eq!(app_site("com.example.app"), None);
    }
}
