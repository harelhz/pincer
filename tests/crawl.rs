//! Crawls lab sites whose content is known exactly and compares the report with the truth.
mod lab;
use lab::*;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

type Log = Arc<Mutex<Vec<(String, String)>>>;

/// Serve a site and record "METHOD path" of every request.
fn site(route: impl Fn(&str) -> Resp + Send + Sync + 'static) -> (String, Log) {
    let log = Log::default();
    let l = log.clone();
    (http(move |r| { l.lock().unwrap().push((r.method.clone(), r.path.clone())); route(&r.path) }), log)
}

fn html(body: impl Into<Vec<u8>>) -> Resp { resp(200, body).with("Content-Type", "text/html; charset=utf-8") }
fn typed(ct: &str, body: impl Into<Vec<u8>>) -> Resp { resp(200, body).with("Content-Type", ct) }
fn to(status: u16, location: &str) -> Resp { resp(status, "").with("Location", location) }
fn gone() -> Resp { resp(404, "<h1>404</h1><a href=/never-follow-links-of-error-pages>home</a>").with("Content-Type", "text/html") }

/// "kind METHOD path [params] status" for each endpoint, with trap pages reduced to their pattern.
fn endpoints(r: &Run, base: &str) -> Vec<String> {
    r.json["endpoints"].as_array().unwrap_or_else(|| panic!("no endpoints\n{}\n{}", r.out, r.err)).iter().map(|e| {
        let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
        let url = s("url").replace(base, "").replace(&base.replace("http", "ws"), "ws");
        let path = url.split('?').next().unwrap_or("").to_string();
        let path = if path.starts_with("/maze/") { "/maze/*".into() } else { path };
        let mut p: Vec<String> = e["params"].as_array().into_iter().flatten().map(|p| p.as_str().unwrap().to_string()).collect();
        p.sort();
        let p = if p.is_empty() { String::new() } else { format!(" [{}]", p.join(",")) };
        format!("{} {} {path}{p} {}", s("kind"), s("method"), e["status"])
    }).collect()
}

fn finding<'a>(r: &'a Run, title: &str) -> Vec<&'a serde_json::Value> {
    r.json["findings"].as_array().into_iter().flatten().filter(|f| f["title"].as_str().unwrap_or("").starts_with(title)).collect()
}

/// Recall and precision against the truth, printing every difference.
fn compare(name: &str, got: &[String], truth: &[String]) {
    let (g, t): (BTreeSet<_>, BTreeSet<_>) = (got.iter().collect(), truth.iter().collect());
    let both = g.intersection(&t).count();
    println!("{name}: {} true endpoints, {} reported, recall {:.1}%, precision {:.1}%", t.len(), g.len(), 100.0 * both as f64 / t.len() as f64, 100.0 * both as f64 / g.len() as f64);
    for m in t.difference(&g) { println!("  missed:  {m}"); }
    for m in g.difference(&t) { println!("  invented: {m}"); }
    assert!(g == t, "{name}: endpoints differ from the ground truth");
}

const INDEX: &str = r##"<!DOCTYPE html><html><head><title>Lab shop</title>
<meta http-equiv="Refresh" content="600; URL='/refreshed'"><meta property="og:url" content="/og-page">
<link rel="stylesheet" href="/css/site.css"><link rel=preconnect href="https://fonts.invalid">
<link rel="canonical" href="/"><script src="https://cdn.invalid/lib.js"></script>
<script src="https://cdn.invalid/pinned.js" integrity="sha384-x" crossorigin></script>
<script src=/js/app.js defer></script></head><body>
<nav><a href="/about#team">About</a><a href='contact.html'>Contact</a><A HREF=/upper>U</A><a href=/unquoted/>q</a>
<a class="x" href="
   /spaced  ">s</a><a href="&#47;entity&#x2D;page">e</a><a href="/multi?a=1&amp;b=2&copy=3">m</a><a href="#top">top</a><a href="">self</a>
<a href="products/">P</a><a href="products/?sort=price&dir=asc">P</a><a href="/blog/">Blog</a><a href="/calendar?month=1&year=2024">C</a>
<a href="/trap/">T</a><a href="/item/1">I</a><a href="/sess">S</a><a href="/maze/">M</a><a href="/redirects">R</a><a href="/encodings">E</a>
<a href="/broken.html">B</a><a href="/embeds">Em</a><a href="/forms">F</a><a href="/errors">Err</a><a href="/downloads">D</a><a href="/spelling">Sp</a></nav>
<a href="/no-such-page">dead</a><a href="/soft/gone">softly dead</a><a href="/soft/real">real</a>
<a href="/logout">Log out</a><a href="/account/delete?id=3">x</a><a href="/items/9?go=1">Delete</a><a href="/items/8" data-method="delete" rel="nofollow">x</a>
<a href="/news?action=unsubscribe">bye</a><a href="/items/7" title="Remove item"><img src="/img/bin.png"></a>
<a href="mailto:sales@labshop.test?subject=x">m</a><a href="tel:+123">t</a><a href="javascript:window.open('/js-href')">j</a><a href="javascript:void(0)">v</a>
<a href="http://elsewhere.invalid/page">out</a><a href="//proto.invalid/x">out</a><a href="ftp://files.invalid/x">ftp</a>
<img src="/img/logo.png" srcset="/img/logo-2x.png 2x, /img/logo,3x.png 3x"><img data-src="/img/lazy.jpg">
<div data-url="/data-url-page" data-config='{"endpoint":"/api/config","n":1}' onclick="location.href='/onclick-page'"></div>
<!-- <a href="/old-admin/">admin</a> --><!-- notes are in /backup/notes.txt --><!-- /nav -->
<noscript><a href="/noscript-page">n</a></noscript><template><a href="/template-page">t</a></template>
<script type="text/template"><a href="/tpl-page">x</a><a href="/users/{{id}}">y</a></script>
<script>var u = "/inline-page"; function f(id){ return fetch(`/api/items/${id}/stock`) }</script>
</body></html>"##;

const APP_JS: &str = r#"import {x} from "./module.js";
const API = "/api/v2"; const re = /["'\/]/g;
fetch("/api/users").then(r => r.json());
fetch("/api/login", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({user: u, pass: p})});
fetch(`${API}/orders?state=${s}`);
axios.put(API + "/orders/" + id, {qty: 1, note});
$.ajax({url: "/ajax/save.php", type: "POST", data: {name: n, mail: m}});
const xhr = new XMLHttpRequest(); xhr.open("DELETE", "/api/users/" + id);
const c = new WebSocket((location.protocol == "https:" ? "wss:" : "ws:") + "//" + location.host + "/live");
const routes = [{path: "/hidden/panel", c: A}, {path: "/users/:id", c: B}];
const mime = ["text/html", "application/json", "MM/DD/YYYY", "./locale/de", "a/b"], no = "/not/there";
// old: fetch("/api/legacy")
graph("query"); function graph(q) { return fetch("/graphql", {method: "POST", body: JSON.stringify({query: q, variables: {}})}); }
//# sourceMappingURL=app.js.map
"#;

fn shop(path: &str) -> Resp {
    let link = |l: &[&str]| html(l.iter().map(|u| format!("<p><a href=\"{u}\">x</a>")).collect::<String>());
    // Every real page has its own text, as on a real site.
    let page = |name: &str| html(format!("<h1>{name}</h1><p>Text about {name}. <a href=/>home</a>"));
    let (p, q) = path.split_once('?').unwrap_or((path, ""));
    let num = |s: &str| s.parse::<u32>().ok();
    let arg = |k: &str| q.split('&').find_map(|x| x.strip_prefix(k)?.strip_prefix('=')).and_then(num);
    match p {
        "/" => html(INDEX).with("Link", "</link-header>; rel=\"next\", <https://fonts.invalid>; rel=preconnect"),
        "/robots.txt" => typed("text/plain", "User-agent: *\nDisallow: /secret-area/ # hush\nDisallow: /private*\nDisallow: /cgi-nothing/\nDisallow: /*.tmp$\nAllow: /\nSitemap: /sitemap-extra.xml\n"),
        "/sitemap.xml" => typed("application/xml", "<?xml version=\"1.0\"?><sitemapindex><sitemap><loc>/sitemap-pages.xml</loc></sitemap></sitemapindex>"),
        "/sitemap-pages.xml" => typed("text/xml", "<urlset><url><loc> /only-in-sitemap </loc></url><url><loc><![CDATA[/cdata?a=1&b=2]]></loc></url></urlset>"),
        "/sitemap-extra.xml" => typed("application/xml", "<urlset><url><loc>/feed.xml</loc></url><url><loc>/extra?x=1&amp;y=2</loc></url></urlset>"),
        "/feed.xml" => typed("application/rss+xml", "<rss><channel><item><link>/from-feed</link></item></channel></rss>"),
        "/about" => link(&["about/team", "./about/history?", "/careers/."]),
        "/about/team" => link(&["./history", "../careers/", "../../../../top", "?"]),
        "/contact.html" => html("<h1>Contact</h1><a href=\"HTTP://LOCALHOST/none\">x</a><p>Mail info@labshop.test or <a href='/contact.html?from=menu'>again</a>"),
        "/products/" if q.is_empty() => html("<a href=item1.html>before base</a><base href=\"/shop/catalog/\"><base href=/wrong/><a href='../sale'>s</a><a href='/shop/../rooted'>r</a><a href='?only=query'>q</a>".to_string()
            + &(2..=12).map(|i| format!("<a href=item{i}.html>{i}</a>")).collect::<String>()),
        "/products/" => page("sorted"),
        _ if p.strip_prefix("/shop/catalog/item").and_then(|s| s.strip_suffix(".html")).and_then(num).is_some_and(|n| (1..=12).contains(&n)) => page(p),
        "/shop/catalog/" => page("catalog"),
        "/blog/" => { let n = arg("page").unwrap_or(1); let mut l = vec![format!("post-{}", ["", "alpha", "beta", "gamma", "delta", "epsilon"][n as usize])]; if n < 5 { l.push(format!("?page={}", n + 1)); } link(&l.iter().map(String::as_str).collect::<Vec<_>>()) }
        "/calendar" => { let (m, y) = (arg("month").unwrap_or(1), arg("year").unwrap_or(2024)); let (nm, ny) = if m == 12 { (1, y + 1) } else { (m + 1, y) }; html(format!("<h1>{m}/{y}</h1><a href='/calendar?month={nm}&year={ny}'>next</a><a href='/calendar?year={}&month={m}'>year</a>", y - 1)) }
        _ if p.starts_with("/trap/") => html(format!("<h1>level {}</h1><a href='deeper/'>on</a>", p.len())),
        _ if p.strip_prefix("/item/").and_then(num).is_some() => { let n = p[6..].parse::<u32>().unwrap(); html(format!("<h1>Item {n}</h1><a href='/item/{}'>n</a><a href='/item/{}'>nn</a>", n + 1, n + 2)) }
        "/sess" => html(format!("<h1>session</h1><a href='/sess?PHPSESSID={0:x}'>a</a><a href='/sess;jsessionid={0:x}'>b</a>", fastrand::u64(..))),
        _ if p.starts_with("/maze/") => html((0..5).map(|_| format!("<a href='/maze/{:016x}'>x</a>", fastrand::u64(..) | 0xa000_0000_0000_0001)).collect::<String>() + p),
        "/redirects" => link(&["/moved", "/loop-a", "/chain-1", "/leave", "/sneaky"]),
        "/moved" => to(301, "/new-home"), "/loop-a" => to(302, "/loop-b"), "/loop-b" => to(302, "/loop-a"),
        "/chain-1" => to(302, "chain-2"), "/chain-2" => to(303, "/chain-3?ok=1"), "/chain-3" => page("chain end"),
        "/leave" => to(302, "https://elsewhere.invalid/landing"), "/sneaky" => to(302, "/logout?now"),
        "/encodings" => link(&["/latin1", "/utf16", "/bom", "/日本語", "/sp ace", "/tab\t\nbed"]),
        "/latin1" => typed("text/html; charset=ISO-8859-1", b"<a href='/caf\xe9'>c</a><a href='/lsearch?q=\xe9'>s</a>".to_vec()),
        "/lsearch" => if q == "q=%E9" { page("latin query") } else { gone() },
        "/utf16" => typed("text/html", [vec![0xff, 0xfe], "<a href='/from-utf16'>é</a>".encode_utf16().flat_map(u16::to_le_bytes).collect()].concat()),
        "/bom" => typed("text/html", "\u{feff}<a href='/from-bom'>x</a>"),
        "/broken.html" => html("<html><div><a href=\"/br-1\"><b><a href='/br-2' <a href=/br-3><p<a href=\"/no-tag\"><!--- odd --!><a href=\"/br-4\" title='<a href=\"/no-1\">'>x</a></div></span><script>if (a</script><a href=/br-5><table><a href = \"/br-6\"><a href=\"/br-7?x=1\"\"><a href='/br-8>never closed</a><a href=\"/br-9\">"),
        "/embeds" => html("<iframe src=/frame.html></iframe><iframe srcdoc=\"<a href='/srcdoc-page'>x</a>\"></iframe><object data='/object.html'></object><embed src='/embed.swf'><map><area href=/area-page></map><video src=/v.mp4 poster=/poster.webp></video><blockquote cite=/quoted>q</blockquote><svg><a xlink:href='/svg-link'/></svg><div style=\"background:url('/img/inline.png')\"></div><button hx-post='/hx/like' hx-target='#x'>l</button><a href='/pinged' ping='/ping-me'>p</a>"),
        "/forms" => html("<form action=/login method=post><input name=user><input type=password name=pass><input type=hidden name=csrf value=a8f5f167f44f4964e6c998dee827110c><button>go</button></form>\
            <form action='/search?old=1'><input name=q><select name=cat></select><input type=submit name=go></form><form id=up action=upload method=POST enctype=multipart/form-data><input type=file name=doc><button formaction=/upload/draft name=draft></button></form><input form=up name=late>\
            <form method=post action='https://pay.invalid/take'><input name=card></form><form action='/broken-form' method=post><input name=one><form action='/second-form' method=post><input name=two></form><form method=dialog><input name=d></form>"),
        "/errors" => link(&["/needs-login", "/forbidden", "/crash", "/gone-for-good"]),
        "/needs-login" => resp(401, "login"), "/forbidden" => resp(403, "<a href=/from-403>x</a>").with("Content-Type", "text/html"), "/crash" => resp(500, "oops"), "/gone-for-good" => resp(410, "gone"),
        "/downloads" => link(&["/files/manual.pdf", "/files/disk.iso", "/files/site.tar.gz", "/get?file=7", "/files/readme.txt", "/files/dump.sql"]),
        "/get" => typed("application/octet-stream", vec![0u8; 40 << 20]),
        "/files/readme.txt" => typed("text/plain", format!("see {}/from-text, or http://elsewhere.invalid/z.", "/not-a-url")),
        "/backup/notes.txt" => typed("text/plain", "remember the milk"),
        "/files/dump.sql" => typed("text/plain", "INSERT INTO x VALUES (1);"),
        "/spelling" => link(&["/%7Euser/", "/~user/", "/a%2fb", "/a%2Fb", "/Case", "/case", "/x//y", "/dots/./a/../b", "/q?b=2&a=1", "/q?a=1&b=2", "/q?a=1&b=2#frag", "\\back\\slash"]),
        "/js/app.js" => typed("application/javascript", APP_JS),
        "/js/module.js" => typed("text/javascript", "export const x = () => fetch('/api/module-data');import('./lazy.js')"),
        "/js/lazy.js" => typed("text/javascript", "export default 1"),
        "/js/app.js.map" => typed("application/json", r#"{"version":3,"sources":["webpack:///src/app.ts","webpack:///src/admin/secret.ts","webpack:///node_modules/x/i.js"],"sourcesContent":["a","b","c"],"mappings":"AAAA"}"#),
        "/css/site.css" => typed("text/css", "@import 'theme.css';body{background:url(../img/bg.png)}"),
        "/css/theme.css" => typed("text/css", "@font-face{src:url(/fonts/a.woff2) format('woff2')}"),
        "/api/users" => typed("application/json", if q.is_empty() { r#"{"next":"/api/users?page=2","items":[{"name":"a/b","url":"\/profile\/alice"}]}"# } else { "[]" }),
        "/api/config" => typed("application/json", r#"{"docs":"/api/openapi.json"}"#),
        "/api/openapi.json" => typed("application/json", r#"{"openapi":"3.0.0","info":{"title":"Shop","version":"1"},"servers":[{"url":"/api/v3"}],"paths":{"/pets":{"get":{"parameters":[{"name":"limit","in":"query"}]},"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"name":{},"tag":{}}}}}}}},"/pets/{petId}":{"get":{},"delete":{"parameters":[{"name":"petId","in":"path"}]}}}}"#),
        "/api/v3/pets" | "/api/v2/orders" | "/api/module-data" => typed("application/json; charset=utf-8", "{}"),
        "/api/items/" => resp(405, "{}").with("Content-Type", "application/json"),
        "/graphql" => resp(400, r#"{"errors":[{"message":"Must provide query string."}]}"#).with("Content-Type", "application/json"),
        "/soft/real" => page("real page in a section with a soft error page"),
        _ if p.starts_with("/soft/") => html(format!("<h1>Post not found</h1><p>There is no post called {}.</p>", &p[6..])),
        "/refreshed" | "/og-page" | "/upper" | "/unquoted/" | "/spaced" | "/entity-page" | "/multi" | "/link-header" | "/js-href" | "/data-url-page" | "/onclick-page" | "/old-admin/" | "/noscript-page"
        | "/template-page" | "/tpl-page" | "/inline-page" | "/secret-area/" | "/private" | "/only-in-sitemap" | "/cdata" | "/extra" | "/from-feed" | "/about/history" | "/careers/" | "/top" | "/shop/sale" | "/rooted" | "/blog/post-alpha"
        | "/blog/post-beta" | "/blog/post-gamma" | "/blog/post-delta" | "/blog/post-epsilon" | "/new-home" | "/caf%C3%A9" | "/from-utf16" | "/from-bom" | "/%E6%97%A5%E6%9C%AC%E8%AA%9E" | "/sp%20ace" | "/tabbed" | "/br-1" | "/br-2" | "/br-3" | "/br-4"
        | "/br-5" | "/br-6" | "/br-7" | "/br-8" | "/br-9" | "/frame.html" | "/srcdoc-page" | "/object.html" | "/area-page" | "/quoted" | "/svg-link" | "/pinged" | "/from-403" | "/~user/" | "/a%2Fb" | "/Case" | "/case" | "/x//y"
        | "/dots/b" | "/q" | "/back/slash" | "/hidden/panel" | "/profile/alice" => page(p),
        _ => gone(),
    }
}

/// Written by hand from the site above, not from the crawler's output.
fn shop_truth() -> Vec<String> {
    let mut t: Vec<String> = Vec::new();
    let mut add = |kind: &str, status: u16, list: &str| for l in list.split_whitespace() {
        // METHOD:path[params]
        let (m, rest) = l.split_once(':').filter(|(m, _)| m.bytes().all(|b| b.is_ascii_uppercase())).unwrap_or(("GET", l));
        let (p, args) = rest.split_once('[').map_or((rest, String::new()), |(p, a)| (p, format!(" [{a}")));
        t.push(format!("{kind} {m} {p}{args} {status}"));
    };
    add("page", 200, "/ /refreshed /og-page /about /contact.html /contact.html[from] /upper /unquoted/ /spaced /entity-page /multi[a,b,copy] /products/ /products/[dir,sort] /blog/ /blog/[page] /calendar[month,year]
        /trap/ /trap/deeper/ /trap/deeper/deeper/ /sess /maze/* /redirects /encodings /broken.html /embeds /forms /errors /downloads /spelling /soft/real /js-href /data-url-page /onclick-page /old-admin/
        /noscript-page /template-page /tpl-page /inline-page /link-header /secret-area/ /private /only-in-sitemap /cdata[a,b] /extra[x,y] /from-feed /about/team /about/history /careers/ /top /shop/sale /rooted /shop/catalog/[only]
        /blog/post-alpha /blog/post-beta /blog/post-gamma /blog/post-delta /blog/post-epsilon /new-home /chain-3[ok] /latin1 /utf16 /bom /caf%C3%A9 /lsearch[q] /from-utf16 /from-bom /%E6%97%A5%E6%9C%AC%E8%AA%9E /sp%20ace /tabbed
        /br-1 /br-2 /br-3 /br-4 /br-5 /br-6 /br-7[x] /br-8 /br-9 /frame.html /srcdoc-page /object.html /area-page /quoted /svg-link /pinged /~user/ /a%2Fb /Case /case /x//y /dots/b /q[a,b] /back/slash /hidden/panel /profile/alice");
    for i in 1..=12 { add("page", 200, &format!("/shop/catalog/item{i}.html")); }
    for i in 1..=20 { add("page", 200, &format!("/item/{i}")); }
    add("page", 301, "/moved");
    add("page", 302, "/loop-a /loop-b /chain-1 /leave /sneaky");
    add("page", 303, "/chain-2");
    add("page", 401, "/needs-login");
    add("page", 403, "/forbidden");
    add("page", 500, "/crash");
    add("page", 200, "/from-403");
    // Never requested: links that change something.
    add("page", 0, "/logout /logout[now] /account/delete[id] /items/9[go] DELETE:/items/8 /news[action] /items/7");
    add("form", 0, "POST:/login[csrf,pass,user] /search[cat,go,q] POST:/upload[doc,draft,late] POST:/upload/draft[doc,draft,late] POST:/broken-form[one] POST:/second-form[two]");
    add("api", 200, "/api/users /api/users[page] /api/config /api/openapi.json /api/v2/orders[state] /api/v3/pets[limit] /api/module-data");
    add("api", 404, "/api/legacy /api/v2");
    add("api", 405, "/api/items/");
    add("api", 0, "POST:/api/login[pass,user] PUT:/api/v2/orders/[note,qty] POST:/ajax/save.php[mail,name] DELETE:/api/users/ POST:/graphql[query,variables] POST:/api/v3/pets[name,tag] /api/v3/pets/{petId} DELETE:/api/v3/pets/{petId}[petId] POST:/hx/like POST:/ping-me");
    add("api", 0, "ws/live");
    add("script", 200, "/js/app.js /js/module.js /js/lazy.js");
    add("file", 200, "/robots.txt /sitemap.xml /sitemap-pages.xml /sitemap-extra.xml /feed.xml /css/site.css /css/theme.css /js/app.js.map /get[file] /files/readme.txt /files/dump.sql /backup/notes.txt");
    add("file", 0, "/img/logo.png /img/logo-2x.png /img/logo,3x.png /img/lazy.jpg /img/bin.png /img/bg.png /img/inline.png /fonts/a.woff2 /embed.swf /v.mp4 /poster.webp /files/manual.pdf /files/disk.iso /files/site.tar.gz");
    add("external", 0, "https://cdn.invalid/lib.js https://cdn.invalid/pinned.js http://elsewhere.invalid/page http://proto.invalid/x https://elsewhere.invalid/landing http://localhost/none POST:https://pay.invalid/take[card]");
    t
}

/// For comparison with other crawlers: cargo test --test crawl serve -- --ignored --nocapture
#[test]
#[ignore = "serves the lab shop for 50 seconds"]
fn serve() {
    let (u, _) = site(shop);
    println!("{u}");
    std::thread::sleep(std::time::Duration::from_secs(50));
}

#[test]
fn finds_exactly_what_the_shop_has() {
    let (u, log) = site(shop);
    let r = pincer(&["crawl", &u, "-d", "12", "--max-pages", "2000"]);
    assert_eq!(r.code, 0, "{}", r.err);
    println!("{}\n{}", r.out, r.err);
    compare("shop", &endpoints(&r, &u), &shop_truth());

    let log = log.lock().unwrap();
    let paths: Vec<&str> = log.iter().map(|l| l.1.as_str()).collect();
    println!("{} requests", log.len());
    assert!(log.iter().all(|l| l.0 == "GET"), "only GET is allowed");
    for bad in ["/logout", "/account/delete", "/items/", "/news", "/login", "/search", "/upload", "/files/disk.iso", "/files/manual.pdf", "/img/", "/hx/", "/ping-me", "/never-follow"] {
        assert!(!paths.iter().any(|p| p.starts_with(bad)), "requested {bad}");
    }
    let count = |p: &str| paths.iter().filter(|x| x.starts_with(p)).count();
    // The entrance of the maze is a page of its own.
    assert_eq!((count("/calendar"), count("/item/"), count("/maze/"), count("/sess")), (20, 20, 21, 1), "traps are capped");
    let unique: BTreeSet<_> = paths.iter().collect();
    assert_eq!(unique.len(), paths.len(), "nothing is requested twice");

    for t in ["Source map exposes", "Password form without encryption", "File upload form", "Links that seem to change", "E-mail addresses (2)", "External scripts", "GraphQL endpoint", "API definition is public"] {
        assert_eq!(finding(&r, t).len(), 1, "{t}: {:?}", titles(&r));
    }
    assert!(finding(&r, "Source map exposes")[0]["detail"].as_str().unwrap().contains("src/admin/secret.ts"));
    assert!(!finding(&r, "External scripts")[0]["detail"].as_str().unwrap().contains("pinned.js"));
    assert!(finding(&r, "Possible").is_empty(), "{:?}", titles(&r));
}

/// A site that answers 200 to everything, repeats the path and changes a counter each time.
#[test]
fn soft_404_everywhere() {
    let n = std::sync::atomic::AtomicU32::new(1000);
    let (u, _) = site(move |path| {
        let i = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nav = "<nav><a href=/>Home</a> <a href=/news>News</a> <a href=/contact>Contact</a> <a href=/dead-link>Old</a></nav>";
        let main = match path {
            "/" => "<h1>Welcome</h1><script>x='/ghost/path';y='/real/path';fetch('/api/ghost')</script><script src=/ghost.js></script>",
            "/news" => "<h1>News</h1><p>Same number of words</p>", "/contact" => "<h1>Contact</h1><p>us here by letter</p>", "/real/path" => "<h1>Real</h1><p>page found by script</p>",
            _ => "<h1>Oops</h1><p>nothing here at {}</p>",
        }.replace("{}", path);
        html(format!("<title>Site</title>{nav}{main}<footer>request {i}</footer>"))
    });
    let r = pincer(&["crawl", &u]);
    println!("{}", r.out);
    // fetch() names the API call in so many words, so it stays in the list.
    let truth = ["page GET / 200", "page GET /news 200", "page GET /contact 200", "page GET /real/path 200", "api GET /api/ghost 200"].map(String::from);
    compare("soft 404", &endpoints(&r, &u), &truth);
}

#[test]
fn single_page_app_keeps_its_routes() {
    let (u, _) = site(|path| match path {
        "/main.js" => typed("text/javascript", "const r=[{path:'/dashboard',c:A},{path:'/admin/users/:id',c:B}];x='/not/a/route';fetch('/api/me')"),
        "/api/me" => resp(401, "{}").with("Content-Type", "application/json"),
        _ => html("<!doctype html><title>App</title><div id=root></div><script src=/main.js></script><a href=/help>Help</a>"),
    });
    let r = pincer(&["crawl", &u]);
    let truth = ["page GET / 200", "page GET /help 200", "page GET /dashboard 200", "page GET /admin/users/ 200", "script GET /main.js 200", "api GET /api/me 401"].map(String::from);
    compare("single-page app", &endpoints(&r, &u), &truth);
    assert!(r.out.contains("single-page app"));
}

/// Pages /1 -> /2 -> ... and a wide start page with 60 links.
#[test]
fn limits_are_exact() {
    let chain = || site(|p| match p.trim_start_matches('/') {
        "" => html("<a href=/a>1</a>"),
        s if s.len() < 20 && s.bytes().all(|b| b == b'a') => html(format!("<p>{s}</p><a href=/{s}a>on</a>")),
        _ => resp(404, ""),
    });
    for depth in [0usize, 1, 2, 5] {
        let (u, log) = chain();
        let r = pincer(&["crawl", &u, "-d", &depth.to_string()]);
        let log = log.lock().unwrap();
        let deepest = log.iter().filter(|l| l.1.trim_start_matches('/').bytes().all(|b| b == b'a')).map(|l| l.1.len() - 1).max();
        assert_eq!(deepest, Some(depth), "{log:?}");
        // The next page is known but was not requested.
        assert!(endpoints(&r, &u).contains(&format!("page GET /{} 0", "a".repeat(depth + 1))), "{}", r.out);
        if depth == 0 { assert_eq!(log.len(), 1, "depth 0 is one request"); }
    }
    for max in [1usize, 2, 3, 7, 40] {
        let (u, log) = site(|p| if p == "/" { html((0..60).map(|i| format!("<a href=/{}>x</a>", ((b'a' + i % 26) as char).to_string().repeat(1 + i as usize / 26))).collect::<String>()) } else if p.len() < 5 { html(format!("<p>{p}")) } else { resp(404, "") });
        let r = pincer(&["crawl", &u, "--max-pages", &max.to_string()]);
        assert_eq!(log.lock().unwrap().len(), max, "--max-pages {max}");
        assert!(r.err.contains("stopped at --max-pages"), "{}", r.err);
    }
}

/// The same crawl gives the same report, however the answers are timed.
#[test]
fn results_do_not_depend_on_timing() {
    let run = || {
        let (u, _) = site(|p| { std::thread::sleep(std::time::Duration::from_millis(fastrand::u64(..15))); let r = shop(p); if p.starts_with("/maze/") { resp(404, "") } else { r } });
        let r = pincer(&["crawl", &u, "--max-pages", "90"]);
        r.json["endpoints"].to_string().replace(u.trim_start_matches("http"), "")
    };
    let first = run();
    assert!(first.len() > 5000);
    for _ in 0..3 { assert_eq!(run(), first); }
}

#[test]
fn scope_and_subdomains() {
    // Acting as the proxy lets one lab server play several hosts.
    let serve = || site(|url| match url {
        "http://shop.test/" => html("<a href=//api.shop.test/v>a</a><a href=http://shop.test:8080/>p</a><a href=http://evilshop.test/>e</a><a href=https://other.test/>o</a><a href=/in>i</a>"),
        "http://shop.test/in" | "http://api.shop.test/v" => html(format!("<p>{url}")),
        _ => resp(404, ""),
    });
    let hosts = |log: &Log| log.lock().unwrap().iter().filter_map(|l| l.1.split('/').nth(2).map(String::from)).collect::<BTreeSet<_>>();
    let (proxy, log) = serve();
    let r = pincer(&["crawl", "shop.test", "-x", &proxy]);
    assert_eq!(hosts(&log).into_iter().collect::<Vec<_>>(), ["shop.test"]);
    assert_eq!(r.json["endpoints"].as_array().unwrap().iter().filter(|e| e["kind"] == "external").count(), 4, "{}", r.out);
    let (proxy, log) = serve();
    pincer(&["crawl", "http://shop.test", "-x", &proxy, "--subdomains"]);
    assert_eq!(hosts(&log).into_iter().collect::<Vec<_>>(), ["api.shop.test", "shop.test"]);
}

#[test]
fn start_page_redirects() {
    let (proxy, _) = site(|url| match url {
        "http://box.test/" => to(301, "http://www.box.test/home"),
        "http://www.box.test/home" => html("<a href=/a>a</a>"), "http://www.box.test/a" => html("<p>a"),
        "http://10.0.0.7/" => to(302, "http://other.test/"),
        _ => resp(404, ""),
    });
    let r = pincer(&["crawl", "http://box.test/", "-x", &proxy]);
    assert!(endpoints(&r, "http://www.box.test").contains(&"page GET /a 200".to_string()), "{}", r.out);
    // Another host is never crawled without being asked for.
    let r = pincer(&["crawl", "http://10.0.0.7/", "-x", &proxy]);
    assert_eq!(finding(&r, "Start page redirects to another host").len(), 1, "{}", r.out);
    assert_eq!(r.json["endpoints"].as_array().unwrap().iter().filter(|e| e["status"] == 200).count(), 0);
}

#[test]
fn cookies_headers_and_throttling() {
    let seen = Arc::new(Mutex::new((0u32, true)));
    let s = seen.clone();
    let u = http(move |r| {
        let mut s = s.lock().unwrap();
        s.1 &= r.headers.get("x-team").map(String::as_str) == Some("blue") && r.headers.get("user-agent").is_some_and(|u| u.starts_with("pincer/"));
        let cookie = r.headers.get("cookie").cloned().unwrap_or_default();
        match r.path.as_str() {
            "/" if !cookie.contains("gate=1") => to(302, "/").with("Set-Cookie", "gate=1; Path=/; HttpOnly"),
            "/" => html("<a href=/busy>b</a>"),
            "/busy" => { s.0 += 1; if s.0 == 1 { resp(429, "slow down").with("Retry-After", "1") } else { html("<p>finally") } }
            _ => resp(404, ""),
        }
    });
    let r = pincer(&["crawl", &u, "-H", "X-Team: blue"]);
    compare("cookie gate", &endpoints(&r, &u), &["page GET / 200", "page GET /busy 200"].map(String::from));
    assert!(seen.lock().unwrap().1, "headers go with every request");
    assert!(r.err.contains("slow down"), "{}", r.err);

    let (u, log) = site(|p| if p == "/" { html((b'a'..=b'j').map(|c| format!("<a href=/{}>x</a>", c as char)).collect::<String>()) } else { resp(404, "") });
    let t = std::time::Instant::now();
    pincer(&["crawl", &u, "--rate", "20"]);
    let n = log.lock().unwrap().len();
    assert!(t.elapsed().as_secs_f64() >= (n - 1) as f64 / 20.0, "{n} requests in {:?}", t.elapsed());
}

#[test]
fn bad_input_and_dead_hosts() {
    for args in [vec!["crawl", "http://127.0.0.1:1"], vec!["crawl", "ftp://x/"], vec!["crawl", "http://"], vec!["crawl", "http://127.0.0.1:1", "-H", "nocolon"], vec!["crawl", "http://127.0.0.1:1", "--max-pages", "0"]] {
        let r = pincer(&args);
        assert_eq!(r.code, 1, "{args:?}");
        assert!(r.err.contains("error:"), "{args:?}: {}", r.err);
    }
}

#[test]
fn secrets_are_found_once_and_masked() {
    // Put together here, so that scanners do not report this file.
    let key = format!("{}{}", "AKIA", "QZ7K2XWLM4TBVC3R");
    let stripe = format!("{}_live_{}", "sk", "9aB3xY7qL2mN8pR4tV6wZ1cD");
    // These two are part of a URL that the report lists.
    let maps = format!("{}{}", "AIza", "SyB7x9Kq2Lm4Nz8Pw3Rt6Vy1Cd5Fg0Hj2Zk");
    let hook = "q7Zk2Xw9Lm4Tb8Vc3Rn6Yp1H".to_string();
    let (mk, hk) = (maps.clone(), hook.clone());
    let k = key.clone();
    let st = stripe.clone();
    let (u, _) = site(move |p| match p {
        "/" => html(format!("<script src=/a.js></script><script src=/b.js></script><script src='http://maps.lab.test/js?key={mk}'></script><!-- db password: {} -->", "Tr0ub4dor&3")),
        "/a.js" | "/b.js" => typed("text/javascript", format!("var cfg={{accessKeyId:'{k}',stripe:\"{st}\",apiKey:'YOUR_API_KEY_12345678'}};fetch('https://hooks.slack.com/services/T0A1B2C3D/B0E1F2G3H/{hk}',{{method:'POST'}})")),
        _ => resp(404, ""),
    });
    let r = pincer(&["crawl", &u]);
    assert_eq!(r.json["findings"].as_array().unwrap().iter().filter(|f| f["category"] == "secrets").count(), 4, "{}", r.out);
    let aws = finding(&r, "AWS access key ID");
    assert!(aws.len() == 1 && aws[0]["detail"].as_str().unwrap().contains("also in 1 other place"), "{aws:?}");
    assert_eq!(finding(&r, "HTML comment mentions credentials").len(), 1);
    assert!(endpoints(&r, &u).iter().any(|e| e.contains("hooks.slack.com/services/T0A1B2C3D/B0E1F2G3H/q7Zk2X****")), "{}", r.json);
    for s in [&key[..], &stripe, &maps, &hook, "Tr0ub4dor"] { assert!(!r.out.contains(s) && !r.err.contains(s) && !r.json.to_string().contains(s), "leaked {s}"); }
}

/// Things a broken or hostile server may send.
#[test]
fn hostile_server() {
    use std::io::{Read, Write};
    let addr = tcp(|mut s| {
        let mut b = [0; 8192];
        while let Ok(n @ 1..) = s.read(&mut b) {
            let req = String::from_utf8_lossy(&b[..n]).into_owned();
            let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut send = |head: &str, body: &[u8]| s.write_all(format!("HTTP/1.1 200 OK\r\n{head}\r\n").as_bytes()).and_then(|()| s.write_all(body)).is_ok();
            let all = |body: &[u8]| format!("Content-Type: text/html\r\nContent-Length: {}\r\n", body.len());
            match path.as_str() {
                "/" => { let b = "<a href=/endless>1</a><a href=/cut>2</a><a href=/junk>3</a><a href=/bad-redirect>4</a><a href='/esc\x1b[31m\u{202e}x'>5</a><a href=/many>6</a><a href=/binary>7</a><form action=/f><input name='\x1b[2Jevil'></form>"; if !send(&all(b.as_bytes()), b.as_bytes()) { return; } }
                // Never ends.
                "/endless" => { if send("Content-Type: text/html\r\nConnection: close\r\n", b"<a href=/from-endless>x</a>") { while s.write_all(&[b'x'; 65536]).is_ok() {} } return; }
                // Promises more than it sends.
                "/cut" => { send("Content-Type: text/html\r\nContent-Length: 5000\r\n", b"<a href=/from-cut>x</a>"); return; }
                "/junk" => { let _ = s.write_all(b"\x00\xff\xfenonsense\r\n\r\n"); return; }
                "/bad-redirect" => { let _ = s.write_all(b"HTTP/1.1 302 \xff\r\nLocation: http://[::bad\xff\r\nSet-Cookie: \xff=\xfe\r\nContent-Length: 0\r\n\r\n"); }
                "/many" => { let b = (0..60_000).map(|i| format!("<a href=/{}/x>", "abcdefghijklmnopqrstuvwxyz".chars().cycle().skip(i % 26).step_by(1 + i % 7).take(3 + i % 11).collect::<String>())).collect::<String>(); if !send(&all(b.as_bytes()), b.as_bytes()) { return; } }
                "/binary" => { let b = [0u8, 1, 2, 255].repeat(1000); if !send(&format!("Content-Length: {}\r\n", b.len()), &b) { return; } }
                "/from-endless" | "/from-cut" => { let b = format!("<p>real {path}"); if !send(&all(b.as_bytes()), b.as_bytes()) { return; } }
                _ => { let _ = s.write_all(b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n"); }
            }
        }
    });
    let u = format!("http://{addr}");
    let t = std::time::Instant::now();
    let r = pincer(&["crawl", &u, "--timeout", "3", "--max-pages", "300"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
    assert!(!r.out.contains('\x1b') && !r.out.contains('\u{202e}') && !r.err.contains('\x1b'), "escape sequences reached the terminal");
    let e = endpoints(&r, &u);
    for want in ["page GET /from-endless 200", "page GET /from-cut 200", "page GET /bad-redirect 302", "form GET /f [[2Jevil] 0"] { assert!(e.iter().any(|x| x == want), "{want}\n{}", r.out); }
    assert!(r.err.contains("failed") && r.err.contains("2 answers were incomplete"), "{}", r.err);
}

#[cfg(unix)]
#[test]
fn ctrl_c_keeps_partial_results() {
    use std::process::{Command, Stdio};
    let (u, _) = site(|p| match p {
        "/" => html("<a href=/fast>f</a><a href=/slow>s</a>"),
        "/slow" => { std::thread::sleep(std::time::Duration::from_secs(20)); html("late") }
        "/fast" => html("<p>fast"),
        _ => resp(404, ""),
    });
    let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stop-{}.json", std::process::id()));
    let t = std::time::Instant::now();
    let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["crawl", &u, "--timeout", "30", "-o"]).arg(&f).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    Command::new("kill").args(["-INT", &c.id().to_string()]).status().unwrap();
    assert!(c.wait().unwrap().success());
    assert!(t.elapsed().as_secs() < 8);
    let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let _ = std::fs::remove_file(&f);
    assert_eq!(j["interrupted"], true);
    assert!(j["endpoints"].as_array().unwrap().iter().any(|e| e["url"].as_str().unwrap().ends_with("/fast") && e["status"] == 200), "{j}");
}

/// Paths requested, without the probes for the error page.
fn asked(log: &Log) -> BTreeSet<String> { log.lock().unwrap().iter().map(|l| l.1.clone()).collect() }

/// `/` sends the browser to `/app`, and every unknown path returns the same shell.
#[test]
fn start_page_redirects_into_a_single_page_app() {
    let (u, _) = site(|path| match path {
        "/" => to(302, "/app"),
        "/main.js" => typed("text/javascript", "const r=[{path:'/dashboard',c:A}];fetch('/api/me')"),
        "/api/me" => resp(401, "{}").with("Content-Type", "application/json"),
        _ => html("<!doctype html><title>App</title><div id=root></div><script src=/main.js></script><a href=/help>Help</a>"),
    });
    let r = pincer(&["crawl", &u]);
    let truth = ["page GET / 302", "page GET /app 200", "page GET /help 200", "page GET /dashboard 200", "script GET /main.js 200", "api GET /api/me 401"].map(String::from);
    compare("redirect to an app", &endpoints(&r, &u), &truth);
    assert!(r.out.contains("single-page app"));
}

/// The site asks for a login before it looks at the path, so real and invented paths get the same answer.
#[test]
fn pages_behind_a_login_are_not_dead_links() {
    for status in [401, 403] {
        let (u, _) = site(move |path| match path {
            "/" => html("<h1>Portal</h1><a href=/admin>a</a><a href=/reports>r</a><a href=/news>n</a><script>x='/guess/this'</script>"),
            "/news" => html("<p>Nothing happened today"),
            _ => resp(status, r#"{"error":"login required"}"#).with("Content-Type", "application/json"),
        });
        let r = pincer(&["crawl", &u]);
        let truth = [format!("page GET /admin {status}"), format!("page GET /reports {status}"), "page GET / 200".into(), "page GET /news 200".into()];
        compare("login wall", &endpoints(&r, &u), &truth);
        assert!(!r.out.contains("do not exist"), "{}", r.out);
    }
}

#[test]
fn every_hint_of_a_dangerous_link_counts() {
    let (u, log) = site(|p| match p {
        "/" => html(r#"<h1>Items</h1><a href="/i/5?a=1"><img src=/t.png></a> <a href="/i/5?a=1">Delete</a>
            <a href="/i/6?b=1" onclick="return confirm('Really?')">go</a><a href="/i/7?c=1"><i class="fa fa-trash"></i></a><a href="/i/8?d=1"><img src=/x.png alt="Remove"></a>
            <a href="/i/9?e=1" data-turbo-confirm="Sure?">x</a><a href="/i/10?f=1" onclick="deleteItem(10)">x</a><a href="/adm?action=reset">r</a><a href="/adm?do=ban&u=4">b</a>
            <a href="/a/delete%20user%20now%21">1</a><a href="/notes.txt?action=delete">2</a><a href="/delete/notes.txt">3</a><a href="/destroy/7.json">4</a><a href="/delete-my-user-account?id=4">5</a>
            <a href="/adm?action=edit">e</a><a href="/skill"><i class="fa fa-star"></i></a><a href="/fine" onclick="track('x')">Trash collection dates</a>"#),
        _ => html(format!("<p>{}", p.replace(['/', '?', '='], " x "))),
    });
    let r = pincer(&["crawl", &u]);
    let asked: Vec<String> = asked(&log).into_iter().filter(|p| p.contains(['?', '%']) || p.contains("/de") || p.len() < 7).collect();
    assert_eq!(asked, ["/", "/adm?action=edit", "/fine", "/skill"]);
    let told = finding(&r, "Links that seem to change something")[0]["detail"].as_str().unwrap().to_string();
    for p in ["/i/5?", "/i/6?", "/i/7?", "/i/8?", "/i/9?", "/i/10?", "action=reset", "do=ban", "/a/delete%20user", "/notes.txt?", "and 3 more"] { assert!(told.contains(p), "{p}: {told}"); }
    // The finding names ten, the report has them all.
    let e = endpoints(&r, &u);
    for p in ["/delete/notes.txt 0", "/destroy/7.json 0", "/delete-my-user-account [id] 0"] { assert!(e.iter().any(|x| x.ends_with(p)), "{p}: {e:?}"); }
}

/// One finding of a kind used to hide all others of that kind on the page.
#[test]
fn a_page_with_many_problems_reports_them_all() {
    let (u, _) = site(|p| match p {
        "/" | "/copy" => html(format!("<h1>{p}</h1><a href=/copy>c</a><a href=/graphql>g</a><a href=http://192.168.7.9/x>x</a><script>var a='http://db.corp.internal/x';fetch('/graphql',{{method:'POST',body:JSON.stringify({{query:q}})}});fetch(base+'/orders/all?page='+n)</script>\
            <form method=post action=http://a.test/in><input type=password name=p></form><form method=post action=http://b.test/in><input type=password name=p></form>\
            <!-- db password: Tr0ub4dor --><!-- ftp password: S3cond9x --><!-- TODO: drop the hard-coded login root/Hunter22! --><!-- password: min 8 characters -->\
            <form id=f action=/one method=post><input name=a></form><button form=f formaction=/two>x</button>")),
        "/graphql" => resp(400, "{\"errors\":[]}").with("Content-Type", "application/json"),
        _ => resp(404, ""),
    });
    let r = pincer(&["crawl", &u]);
    let detail = |t: &str| { let f = finding(&r, t); assert_eq!(f.len(), 1, "{t}: {:?}", titles(&r)); f[0]["detail"].as_str().unwrap().to_string() };
    for (title, parts) in [("Internal host", ["192.168.7.9", "db.corp.internal"]), ("Password form posts to another host", ["a.test", "b.test"]), ("HTML comment mentions credentials", ["db password: Tr****", "ftp password: S3****"]),
        ("Paths that scripts use behind an unknown address", ["/orders/all", "page="]), ("GraphQL endpoint", ["answers", "400"])] {
        for p in parts { assert!(detail(title).contains(p), "{title}: {}", detail(title)); }
    }
    assert!(detail("Internal host").contains("also on 1 other page"), "{}", r.out);
    assert!(detail("HTML comment has a security to-do").contains("login r****"), "{}", r.out);
    for s in ["Hunter22", "Tr0ub4dor", "S3cond9x"] { assert!(!r.out.contains(s) && !r.json.to_string().contains(s), "leaked {s}"); }
    let e = endpoints(&r, &u);
    for want in ["form POST /one [a] 0", "form POST /two [a] 0"] { assert!(e.iter().any(|x| x == want), "{want}: {e:?}"); }
}

#[test]
fn login_from_the_url_is_used() {
    let u = http(|r| match (r.headers.get("authorization").map(String::as_str), r.path.as_str()) {
        (Some("Basic YWxpY2U6cEBzcw=="), "/") => html("<a href=/in>in</a>"), (Some("Basic YWxpY2U6cEBzcw=="), "/in") => html("<p>inside"),
        (None, _) => resp(401, "login"), _ => resp(404, ""),
    });
    let r = pincer(&["crawl", &u.replace("http://", "http://alice:p%40ss@")]);
    compare("basic login", &endpoints(&r, &u), &["page GET / 200", "page GET /in 200"].map(String::from));
    assert!(!r.json.to_string().contains("p%40ss"));
}

#[test]
fn endless_redirects_leave_requests_for_the_rest() {
    let (u, log) = site(|p| match p {
        "/" => html("<a href=/hop>h</a><a href=/after>a</a>"), "/after" => html("<p>after <a href=/later>l</a>"), "/later" => html("<p>later on"),
        "/robots.txt" | "/sitemap.xml" => resp(404, ""),
        _ => to(302, &format!("/{}", std::iter::repeat_with(fastrand::lowercase).take(9).collect::<String>())),
    });
    let r = pincer(&["crawl", &u, "--max-pages", "60"]);
    assert!(endpoints(&r, &u).contains(&"page GET /later 200".to_string()), "{}", r.out);
    assert!(log.lock().unwrap().len() < 25, "{}", log.lock().unwrap().len());
    // The start page works, only its target does not.
    let (u, _) = site(|p| if p == "/" { to(302, "http://127.0.0.1:1/") } else { resp(404, "") });
    let r = pincer(&["crawl", &u, "--rate", "4000000000"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(endpoints(&r, &u).contains(&"page GET / 302".to_string()), "{}", r.out);
}

/// `<url><loc>/packed</loc></url>`, by zlib.
const PACKED: &[u8] = &[31, 139, 8, 0, 0, 0, 0, 0, 0, 3, 179, 41, 45, 202, 177, 179, 201, 201, 79, 182, 211, 47, 72, 76, 206, 78, 77, 177, 209, 7, 113, 108, 244, 65, 226, 0, 229, 104, 33, 112, 29, 0, 0, 0];
/// `fetch('/packed-api/v1/x')`
const PACKED_JS: &[u8] = &[31, 139, 8, 0, 0, 0, 0, 0, 0, 3, 75, 75, 45, 73, 206, 208, 80, 215, 47, 72, 76, 206, 78, 77, 209, 77, 44, 200, 212, 47, 51, 212, 175, 80, 215, 4, 0, 165, 88, 123, 151, 25, 0, 0, 0];

#[test]
fn compressed_answers_and_other_alphabets() {
    let (u, log) = site(|p| match p {
        "/" => html("<script src=/a.js></script><a href=/ru>r</a><a href=/br>b</a>"),
        "/robots.txt" => typed("text/plain", "Sitemap: /sitemap.xml.gz\n"),
        "/sitemap.xml.gz" => typed("application/x-gzip", PACKED),
        "/packed" => html("<p>found in the sitemap"),
        // A file store that keeps its scripts compressed.
        "/a.js" => typed("text/javascript", PACKED_JS).with("Content-Encoding", "gzip"),
        "/br" => html([139u8, 2, 128, 60, 97, 62, 3].to_vec()).with("Content-Encoding", "br"),
        // Paths go out as UTF-8 and queries in the character set of the page.
        "/ru" => typed("text/html; charset=windows-1251", b"<a href='/\xea\xee\xf2?q=\xea\xee\xf2'>x</a>".to_vec()),
        "/%D0%BA%D0%BE%D1%82?q=%EA%EE%F2" => html("<p>cat"),
        _ => resp(404, ""),
    });
    let r = pincer(&["crawl", &u]);
    let truth = ["page GET / 200", "page GET /ru 200", "page GET /br 200", "page GET /packed 200", "page GET /%D0%BA%D0%BE%D1%82 [q] 200", "script GET /a.js 200", "api GET /packed-api/v1/x 404", "file GET /robots.txt 200", "file GET /sitemap.xml.gz 200"].map(String::from);
    compare("compression and alphabets", &endpoints(&r, &u), &truth);
    assert!(r.err.contains("1 answer came in a compression"), "{}", r.err);
    assert_eq!(asked(&log).iter().filter(|p| p.contains('?')).count(), 1);
}

/// Many pages of one directory share a line, which must still name them.
#[test]
fn long_lists_keep_the_names() {
    let (u, _) = site(|p| match p {
        "/" => html((0..60).map(|i| format!("<a href=/x/{0}>{0}</a>", if i == 7 { "admin".into() } else { format!("p{}{}", (b'a' + i / 26) as char, (b'a' + i % 26) as char) })).collect::<String>() + "<form action=/find><input name=q></form>"),
        _ if p.starts_with("/x/") => html(format!("<h1>{p}</h1>")),
        _ => resp(404, ""),
    });
    let r = pincer(&["crawl", &u]);
    assert!(r.out.contains("/x/*") && r.out.contains("×60: admin, paa, pab") && r.out.contains("GET /find  [q]"), "{}", r.out);
}

/// Static files are neither pages nor an API, whatever type the server gives them.
#[test]
fn files_are_listed_as_files() {
    let json = |s: &str| typed("application/json", s);
    let (u, _) = site(move |p| match p {
        "/" => html("<a href=/lib/x.min.js>x</a><a href=/package.json>p</a><a href=/lib/api/task.rb>t</a><a href=/v1.2/users>v</a><link rel=manifest href=/site.webmanifest><script>fetch('/data.json')</script>"),
        "/lib/x.min.js" => typed("text/javascript", "1\n//# sourceMappingURL=x.map"), "/lib/api/task.rb" => typed("text/plain", "puts 1"),
        "/lib/x.map" => json(r#"{"version":3,"sources":["x.js"],"sourcesContent":["// by joe@library.test"],"mappings":""}"#),
        "/package.json" | "/data.json" => json("{\"a\":1}"), "/v1.2/users" => json("[]"), "/site.webmanifest" => typed("application/manifest+json", "{}"),
        _ => resp(404, ""),
    });
    let r = pincer(&["crawl", &u]);
    let truth = ["page GET / 200", "script GET /lib/x.min.js 200", "file GET /package.json 200", "page GET /lib/api/task.rb 200", "api GET /v1.2/users 200", "file GET /site.webmanifest 200", "api GET /data.json 200", "file GET /lib/x.map 200"].map(String::from);
    compare("files", &endpoints(&r, &u), &truth);
    assert!(finding(&r, "E-mail").is_empty() && finding(&r, "Source map")[0]["detail"].as_str().unwrap().starts_with("1 original file, "));
}

/// Small pages that multiply into gigabytes or hours. Each used to exhaust memory or run for minutes.
#[cfg(unix)]
#[test]
fn hostile_sizes() {
    use std::process::{Command, Stdio};
    type Body = Box<dyn Fn(&str) -> String + Send + Sync>;
    let word = |n: usize| std::iter::repeat_with(fastrand::lowercase).take(n).collect::<String>();
    let cases: [(&str, Body); 3] = [
        ("a long base in front of short links", Box::new(move |p| if p == "/" { format!("<base href='/{}/'>{}", "A".repeat(1_000_000), (0..20_000).map(|_| format!("<a href={}>", word(5))).collect::<String>()) } else { String::new() })),
        ("fields that belong to forms elsewhere", Box::new(|_| (0..60_000).map(|i| format!("<form id=f{i}><input form=f{} name=a>", 59_999 - i)).collect())),
        ("a new secret in every line", Box::new(move |p| {
            if p == "/" { return (0..250).map(|_| format!("<script src=/{}.js></script>", word(9))).collect(); }
            (0..200).map(|_| format!("x='ghp_{}';fetch('/{}?k=1')\n", std::iter::repeat_with(fastrand::alphanumeric).take(36).collect::<String>(), word(9))).collect()
        })),
    ];
    for (name, body) in cases {
        let (u, _) = site(move |p| match p { "/robots.txt" | "/sitemap.xml" => resp(404, ""), _ if p.ends_with(".js") => typed("text/javascript", body(p)), _ => html(body(p)) });
        let t = std::time::Instant::now();
        let mut c = Command::new("sh").args(["-c", "ulimit -v 6000000; exec \"$0\" crawl \"$1\" --max-pages 80", env!("CARGO_BIN_EXE_pincer"), &u]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let ok = loop {
            if let Some(s) = c.try_wait().unwrap() { break s.success(); }
            if t.elapsed().as_secs() > 60 { let _ = c.kill(); break false; }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        println!("{name}: {:?}", t.elapsed());
        assert!(ok, "{name}: failed after {:?}", t.elapsed());
    }
}
