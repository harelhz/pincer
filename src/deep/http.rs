//! Management APIs that speak HTTP, and NTLM facts from web servers and WinRM.
//!
//! An ordinary web server gets a single request here. More follow only when
//! the port or the front page points at a known product.
use super::wire::{b64, unb64};
use super::{Job, ntlm};
use crate::report::Severity;
use reqwest::{Method, RequestBuilder, header::HeaderMap};
use serde_json::Value;
use std::time::Duration;

const CAP: usize = 2 << 20;

struct Page { status: u16, headers: HeaderMap, body: Vec<u8> }

impl Page {
    /// A list that was cut off at `CAP` still counts as far as it goes.
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).ok().or_else(|| serde_json::from_slice(&mend(&self.body).filter(|_| self.body.len() > CAP)?).ok()).unwrap_or_default()
    }
    fn has(&self, s: &str) -> bool { super::wire::find(&self.body, s.as_bytes()).is_some() }
    fn header(&self, k: &str) -> &str { self.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("") }
    fn challenges(&self) -> impl Iterator<Item = &str> { self.headers.get_all("www-authenticate").iter().filter_map(|v| v.to_str().ok()) }
}

/// Close truncated JSON after the last value that is known to be complete.
fn mend(b: &[u8]) -> Option<Vec<u8>> {
    let mut open = Vec::new();
    // Where to cut, and how many brackets are open there. Since then others
    // can only have been added, because a closing one moves the cut.
    let mut good = None;
    let (mut text, mut escaped) = (false, false);
    for (i, c) in b.iter().enumerate() {
        match c {
            _ if escaped => escaped = false,
            b'\\' if text => escaped = true,
            b'"' => text = !text,
            _ if text => {}
            b'[' => open.push(b']'),
            b'{' => open.push(b'}'),
            b']' | b'}' => { open.pop()?; good = Some((i + 1, open.len())); }
            b',' => good = Some((i, open.len())),
            _ => {}
        }
    }
    let (end, depth) = good?;
    Some(b.get(..end)?.iter().chain(open.get(..depth)?.iter().rev()).copied().collect())
}

async fn fetch(r: RequestBuilder) -> Option<Page> {
    let mut r = r.send().await.ok()?;
    let (status, headers) = (r.status().as_u16(), r.headers().clone());
    let mut body = Vec::new();
    while let Ok(Some(c)) = r.chunk().await {
        body.extend_from_slice(&c);
        if body.len() > CAP { break; }
    }
    Some(Page { status, headers, body })
}

/// Requests only ever go to the scanned address; a second DNS record must not
/// send them elsewhere. Plain ones carry the name in a header. TLS needs it in
/// the URL to pick the right certificate, so `pinned` answers the lookup.
fn request(j: &Job<'_>, method: Method, path: &str) -> RequestBuilder {
    let (addr, http) = (j.addr, &j.http);
    match j.name {
        Some(n) if j.tls => http.request(method, format!("https://{n}:{}{path}", addr.port())),
        Some(n) => http.request(method, format!("http://{addr}{path}")).header("Host", format!("{n}:{}", addr.port())),
        None => http.request(method, format!("{}://{addr}{path}", if j.tls { "https" } else { "http" })),
    }
}
fn pinned(j: &Job<'_>, name: &str) -> Option<reqwest::Client> {
    // As in net::client, which offers no way to fix the address. The override
    // is looked up by the name as the URL spells it, such as in lower case.
    let url = reqwest::Url::parse(&format!("https://{name}/")).ok()?;
    let limit = (j.cx.wait * 4).max(Duration::from_secs(1));
    reqwest::Client::builder().user_agent(crate::net::UA).danger_accept_invalid_certs(true).http1_only().no_proxy()
        .redirect(reqwest::redirect::Policy::none()).timeout(limit).connect_timeout(limit).resolve(url.host_str()?, j.addr).build().ok()
}
async fn get(j: &Job<'_>, path: &str) -> Option<Page> { fetch(request(j, Method::GET, path)).await }

fn str<'a>(v: &'a Value, path: &str) -> &'a str { v.pointer(path).and_then(Value::as_str).unwrap_or("") }
fn strings(v: &Value, list: &str, item: &str) -> Vec<String> {
    v.pointer(list).and_then(Value::as_array).into_iter().flatten().map(|x| str(x, item).to_string()).filter(|s| !s.is_empty()).collect()
}

pub async fn run(j: &mut Job<'_>) -> Option<()> {
    let root = match front(j).await {
        Some(r) => r,
        // The port alone does not say whether it is HTTPS, so try the other way.
        None if !j.svc.is_http() => { j.tls = !j.tls; front(j).await? }
        None => return None,
    };
    j.svc.tls = j.tls;
    j.confirm(if j.tls { "https" } else { "http" });
    login_info(j, &root).await;
    let v = root.json();
    let (name, port) = (j.svc.name.clone(), j.addr.port());
    let is = |n: &str, ports: &[u16]| name.starts_with(n) || ports.contains(&port);
    if is("elasticsearch", &[9200]) || v.get("cluster_name").is_some() || root.has("You Know, for Search") || root.has("security_exception") { return elastic(j, &root).await; }
    if v.get("couchdb").is_some() { return couchdb(j, &v).await; }
    if is("docker", &[2375, 2376]) { return docker(j).await; }
    if is("kubelet", &[10250, 10255]) { return kubelet(j).await; }
    if is("kubernetes", &[6443]) || str(&v, "/kind") == "Status" || v.get("paths").is_some() { return kubernetes(j).await; }
    if is("etcd", &[2379, 4001]) { return etcd(j).await; }
    if is("consul", &[8500, 8501]) || root.has("Consul by HashiCorp") { return consul(j).await; }
    if is("prometheus", &[9090]) || root.has("<title>Prometheus") || matches!(root.header("location"), "/graph" | "/query") { return prometheus(j).await; }
    // How Docker words a missing page, on whatever port it listens.
    if str(&v, "/message") == "page not found" { return docker(j).await; }
    None
}

async fn front(j: &mut Job<'_>) -> Option<Page> {
    if let Some(n) = j.name.filter(|_| j.tls) { j.http = pinned(j, n)?; }
    get(j, "/").await
}

/// Web servers with Windows logins name the host in their NTLM challenge.
async fn login_info(j: &mut Job<'_>, root: &Page) -> Option<()> {
    let winrm = matches!(j.addr.port(), 5985 | 5986 | 47001) || j.svc.name.starts_with("winrm");
    let token = b64(&ntlm::negotiate());
    let ask = |scheme: &str| format!("{scheme} {token}");
    let r = if winrm {
        // Windows refuses a POST that does not state its length.
        let r = fetch(request(j, Method::POST, "/wsman").header("Authorization", ask("Negotiate")).header("Content-Length", "0")).await?;
        let methods: Vec<String> = r.challenges().filter_map(|c| c.split(' ').next()).map(str::to_string).collect();
        if r.status == 401 && !methods.is_empty() {
            j.fact("role", "Windows Remote Management (WinRM)");
            j.list("auth", &methods);
            if !j.tls && methods.iter().any(|m| m.eq_ignore_ascii_case("basic")) {
                j.add(Severity::Low, "WinRM offers Basic login without encryption", "Passwords sent this way can be read by anyone on the path.",
                    "Set winrm/config/service/auth Basic to false, or serve WinRM over HTTPS only.");
            }
        }
        r
    } else {
        // "Negotiate" alone can mean Kerberos only; Windows accepts NTLM in it.
        let scheme = ["NTLM", "Negotiate"].into_iter().find(|s| root.challenges().any(|c| c.split(' ').next().is_some_and(|w| w.eq_ignore_ascii_case(s))))?;
        fetch(request(j, Method::GET, "/").header("Authorization", ask(scheme))).await?
    };
    let c = r.challenges().filter_map(|c| c.split_once(' ')).find_map(|(_, t)| ntlm::challenge(&unb64(t.split(',').next()?)?))?;
    j.ntlm(&c);
    Some(())
}

async fn elastic(j: &mut Job<'_>, root: &Page) -> Option<()> {
    let v = root.json();
    if root.status == 401 && (root.has("security_exception") || root.has("Unauthorized")) { j.fact("auth", "required"); return None; }
    let number = str(&v, "/version/number");
    if number.is_empty() { return None; }
    let (product, fix) = if str(&v, "/version/distribution") == "opensearch" {
        ("OpenSearch", "Install and turn on the security plugin (plugins.security.disabled: false), create users, and bind to internal addresses only.")
    } else {
        ("Elasticsearch", "Turn on security (xpack.security.enabled: true), create users, and bind to internal addresses only.")
    };
    j.product(product, number);
    j.fact("cluster", str(&v, "/cluster_name"));
    j.fact("node", str(&v, "/name"));
    let r = get(j, "/_cat/indices?format=json&h=index").await?;
    if r.status != 200 { return None; }
    let names: Vec<String> = strings(&r.json(), "", "/index").into_iter().filter(|n| !n.starts_with('.')).collect();
    j.fact("anonymous", "indices readable");
    j.list("databases", &names);
    // Only the listing was tried: an anonymous role may still limit the rest.
    let found = if names.is_empty() { "No user indices exist yet.".into() } else { format!("Indices: {}", super::join(&names, 400)) };
    j.add(Severity::High, &format!("{product} accepts unauthenticated requests"),
        format!("The index list came back without a login. Unless an anonymous role sets limits, all data can be read and changed. {found}"), fix);
    Some(())
}

async fn couchdb(j: &mut Job<'_>, root: &Value) -> Option<()> {
    j.product("CouchDB", str(root, "/version"));
    let r = get(j, "/_all_dbs").await?;
    if r.status == 401 { j.fact("auth", "required"); }
    if r.status != 200 { return None; }
    let names = strings(&r.json(), "", "");
    // Without any admin account every visitor is one ("admin party").
    let admin = get(j, "/_session").await.is_some_and(|s| s.json().pointer("/userCtx/roles").and_then(Value::as_array).is_some_and(|r| r.iter().any(|x| x == "_admin")));
    j.fact("anonymous", if admin { "administrator" } else { "database list" });
    j.list("databases", &names);
    if admin {
        j.add(Severity::High, "CouchDB gives everyone administrator rights", format!("No admin account exists. Databases: {}", super::join(&names, 400)),
            "Create an admin account in local.ini and set require_valid_user = true.");
    } else {
        j.add(Severity::Medium, "CouchDB lists databases without a login", format!("Databases: {}. Their contents may be readable too.", super::join(&names, 400)),
            "Set require_valid_user = true and restrict each database to its members.");
    }
    Some(())
}

async fn docker(j: &mut Job<'_>) -> Option<()> {
    let r = get(j, "/version").await?;
    let v = r.json();
    if r.status != 200 || str(&v, "/ApiVersion").is_empty() { return None; }
    j.product("Docker", str(&v, "/Version"));
    j.fact("api_version", str(&v, "/ApiVersion"));
    j.fact("kernel", str(&v, "/KernelVersion"));
    if let Some(i) = get(j, "/info").await.filter(|r| r.status == 200).map(|r| r.json()) {
        j.host(str(&i, "/Name"));
        j.fact("os", str(&i, "/OperatingSystem"));
    }
    let names: Vec<String> = match get(j, "/containers/json?all=1").await.filter(|r| r.status == 200) {
        Some(r) => r.json().as_array().into_iter().flatten().map(|c| format!("{} ({})", str(c, "/Names/0").trim_start_matches('/'), str(c, "/Image"))).collect(),
        None => return None, // an authorization plugin is in the way
    };
    j.fact("anonymous", "full access");
    j.list("containers", &names);
    // Same title as the version check uses, so that repeats can be merged.
    j.add(Severity::Critical, if j.tls { "Docker API exposed without client certificates" } else { "Docker API exposed without TLS" },
        format!("Whoever reaches this port can start a container with the host's disk mounted, which means root on the host. Containers: {}", if names.is_empty() { "none".into() } else { super::join(&names, 300) }),
        "Stop listening on TCP and use the local socket or SSH. If TCP is needed, require client certificates (--tlsverify).");
    Some(())
}

async fn kubernetes(j: &mut Job<'_>) -> Option<()> {
    // The version is public by default, so on its own it is not a problem.
    let v = get(j, "/version").await?.json();
    if !str(&v, "/gitVersion").is_empty() {
        j.product("Kubernetes API", str(&v, "/gitVersion").trim_start_matches('v'));
        j.fact("platform", str(&v, "/platform"));
    }
    let r = get(j, "/api/v1/namespaces?limit=100").await?;
    let v = r.json();
    match (r.status, str(&v, "/kind")) {
        (200, "NamespaceList") => {}
        (401, "Status") => { j.fact("auth", "required"); return None; }
        (403, "Status") => { j.fact("auth", "anonymous requests are identified but denied"); return None; }
        _ => return None,
    }
    let names = strings(&v, "/items", "/metadata/name");
    j.fact("anonymous", "cluster readable");
    j.list("namespaces", &names);
    j.add(Severity::High, "Kubernetes API answers anonymous users", format!("Namespaces readable without a login: {}. Check for secrets and pod creation with 'kubectl auth can-i --list'.", super::join(&names, 300)),
        "Remove role bindings for system:anonymous and system:unauthenticated, or set --anonymous-auth=false.");
    Some(())
}

async fn kubelet(j: &mut Job<'_>) -> Option<()> {
    let r = get(j, "/pods").await?;
    // Its own words, so that a proxy on this port is not taken for one.
    if matches!(r.status, 401 | 403) && (r.body.starts_with(b"Unauthorized") || r.body.starts_with(b"Forbidden (user=")) {
        j.product("Kubelet", "");
        j.fact("auth", "required");
        return None;
    }
    if r.status != 200 || !r.has("PodList") { return None; }
    j.product("Kubelet", "");
    let pods: Vec<String> = r.json().pointer("/items").and_then(Value::as_array).into_iter().flatten()
        .map(|p| format!("{}/{}", str(p, "/metadata/namespace"), str(p, "/metadata/name"))).collect();
    j.fact("anonymous", "pods readable");
    j.list("pods", &pods);
    if j.addr.port() == 10255 {
        j.add(Severity::Medium, "Kubelet read-only port is open", format!("Pod definitions, which often contain passwords in environment variables, are public. Pods: {}", super::join(&pods, 300)), "Set --read-only-port=0.");
    } else {
        j.add(Severity::High, "Kubelet API accepts anonymous requests", format!("With this setup, commands can usually be run in every container on the node. Pods: {}", super::join(&pods, 300)),
            "Set authentication.anonymous.enabled=false and authorization.mode=Webhook in the kubelet configuration.");
    }
    Some(())
}

async fn etcd(j: &mut Job<'_>) -> Option<()> {
    let v = get(j, "/version").await?.json();
    let version = str(&v, "/etcdserver");
    if version.is_empty() { return None; }
    j.product("etcd", version);
    // Names of a few keys, never their values. "AA==" is a zero byte: from
    // the first key to the last.
    let ask = r#"{"key":"AA==","range_end":"AA==","keys_only":true,"limit":"20"}"#;
    let mut found = None;
    for api in ["/v3", "/v3beta", "/v3alpha"] {
        let r = fetch(request(j, Method::POST, &format!("{api}/kv/range")).header("Content-Type", "application/json").body(ask)).await?;
        if r.status == 404 { continue; }
        if r.has("user name is empty") || matches!(r.status, 401 | 403) { j.fact("auth", "required"); return None; }
        let v = r.json();
        if r.status == 200 && v.get("header").is_some() {
            let keys: Vec<String> = strings(&v, "/kvs", "/key").iter().filter_map(|k| unb64(k)).map(|k| super::wire::text(&k)).collect();
            let count = str(&v, "/count").parse::<u64>().unwrap_or(0);
            if count > 0 { found = Some((count, keys)); break; }
            found = Some((0, keys));
        }
        break;
    }
    if found.as_ref().is_none_or(|(n, _)| *n == 0) {
        // Version 2 keeps its keys in a separate store.
        if let Some(r) = get(j, "/v2/keys/").await.filter(|r| r.status == 200 && r.has("\"node\"")) {
            let keys = strings(&r.json(), "/node/nodes", "/key");
            found = Some((keys.len() as u64, keys));
        }
    }
    let (count, keys) = found?;
    j.fact("anonymous", "full access");
    j.list("keys", &keys);
    j.add(Severity::High, "etcd accepts unauthenticated requests",
        if count == 0 { "The key store can be read and changed. It is empty right now.".into() }
        else { format!("{count} keys can be read and changed, for example: {}. In a Kubernetes cluster this includes every secret.", super::join(&keys, 300)) },
        "Require client certificates (--client-cert-auth) and enable authentication (etcdctl auth enable).");
    Some(())
}

async fn consul(j: &mut Job<'_>) -> Option<()> {
    let r = get(j, "/v1/agent/self").await?;
    if r.status == 403 && r.has("ermission denied") { j.product("Consul", ""); j.fact("auth", "required"); return None; }
    let v = r.json();
    if r.status != 200 || str(&v, "/Config/Version").is_empty() { return None; }
    j.product("Consul", str(&v, "/Config/Version"));
    j.host(str(&v, "/Config/NodeName"));
    j.fact("datacenter", str(&v, "/Config/Datacenter"));
    let services: Vec<String> = get(j, "/v1/catalog/services").await.and_then(|r| r.json().as_object().map(|o| o.keys().cloned().collect())).unwrap_or_default();
    j.fact("anonymous", "agent readable");
    j.list("services", &services);
    let scripts = v.pointer("/DebugConfig/EnableRemoteScriptChecks") == Some(&Value::Bool(true));
    let names = super::join(&services, 300);
    if scripts {
        j.add(Severity::Critical, "Consul lets anyone run commands", format!("Remote script checks are on and no token is needed, so a registered check runs as a program. Services: {names}"),
            "Set enable_script_checks = false (or use enable_local_script_checks) and turn on ACLs with a default policy of deny.");
    } else {
        j.add(Severity::Medium, "Consul is readable without a token", format!("Services, nodes and often the key/value store are open. Services: {names}"),
            "Turn on ACLs with default_policy = \"deny\".");
    }
    Some(())
}

async fn prometheus(j: &mut Job<'_>) -> Option<()> {
    let r = get(j, "/api/v1/status/buildinfo").await?;
    let v = r.json();
    if r.status != 200 || str(&v, "/status") != "success" { return None; }
    j.product("Prometheus", str(&v, "/data/version"));
    let targets = match get(j, "/api/v1/targets?state=active").await { Some(r) => strings(&r.json(), "/data/activeTargets", "/scrapeUrl"), None => Vec::new() };
    j.fact("anonymous", "metrics readable");
    j.list("targets", &targets);
    j.add(Severity::Medium, "Prometheus is readable without a login", format!("Metrics, configuration and internal addresses are public. Targets: {}", if targets.is_empty() { "none".into() } else { super::join(&targets, 350) }),
        "Put it behind a proxy with a login, or set basic_auth_users in the web configuration file.");
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncated_json() {
        let all = br#"{"kind":"L","items":[{"name":"a, ]}\" b"},{"name":"c","n":[1,2]},{"name":"d"}]}"#;
        let names = |b: &[u8]| mend(b).map(|m| strings(&serde_json::from_slice::<Value>(&m).unwrap(), "/items", "/name"));
        // Whatever the cut, the result is valid and starts like the original.
        for n in 0..=all.len() {
            if let Some(found) = names(&all[..n]) { assert!(["a, ]}\" b", "c", "d"].iter().zip(&found).all(|(a, b)| a == b), "{n}: {found:?}"); }
        }
        assert_eq!(names(&all[..60]).unwrap(), ["a, ]}\" b", "c"]);
        crate::deep::wire::tests::torture(all, |b| { mend(b); });
    }
}
