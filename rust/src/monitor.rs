//! Native read-only Linux inventory, neighbor table and Kea memfile monitoring.
use crate::{auth, Error, Result};
use ipnet::IpNet;
use serde_json::{json, Value};
use std::{collections::{BTreeMap, BTreeSet}, fs, net::{IpAddr, Ipv4Addr}, path::{Path, PathBuf}, time::Duration};
use tokio::{process::Command, time::timeout};

pub const CONFIG: &str = "/var/lib/router-manager/config.json";
const NETWORKD: &str = "/etc/systemd/network";
const LEASES: &str = "/var/lib/kea/kea-leases4.csv";

pub fn strval<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}
pub fn array(v: &Value) -> &[Value] { v.as_array().map(Vec::as_slice).unwrap_or_default() }
pub fn read_config() -> Result<Value> {
    match fs::read(CONFIG) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| Error::internal(format!("Invalid config.json: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(Error::internal(format!("Unable to read config.json: {e}"))),
    }
}
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s != "." && s != ".." &&
        s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
}
pub fn mac(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase().replace('-', ":");
    let parts: Vec<_> = s.split(':').collect();
    (parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))).then_some(s)
}
pub fn alias(config: &Value, m: &str) -> String {
    config["dhcp_lease_aliases"][m].as_str().unwrap_or("").to_owned()
}
pub async fn cmd(program: &str, args: &[&str]) -> Result<String> {
    let mut command = Command::new(program);
    command.args(args).kill_on_drop(true).env("LC_ALL", "C");
    let output = timeout(Duration::from_secs(8), command.output()).await
        .map_err(|_| Error::unavailable(format!("{program} timed out")))?
        .map_err(|e| Error::unavailable(format!("Unable to execute {program}: {e}")))?;
    if !output.status.success() {
        return Err(Error::unavailable(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim())));
    }
    String::from_utf8(output.stdout).map_err(|_| Error::internal(format!("{program} returned invalid UTF-8")))
}
pub async fn cmd_json(program: &str, args: &[&str]) -> Result<Value> {
    serde_json::from_str(&cmd(program,args).await?)
        .map_err(|e| Error::internal(format!("Invalid JSON from {program}: {e}")))
}
pub fn read_trim(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path).unwrap_or_default().trim().to_owned()
}
pub fn hostname() -> String { read_trim("/proc/sys/kernel/hostname") }
pub fn interface_rows(raw: &Value, sys: &Path, networkd: &Path) -> Vec<Value> {
    array(raw).iter().filter_map(|item| {
        let name = strval(item,"ifname");
        if !valid_name(name) { return None; }
        let base = sys.join(name);
        let kind = strval(&item["linkinfo"], "info_kind");
        let vlan = kind == "vlan" || Path::new("/proc/net/vlan").join(name).exists();
        let (category,label) = if kind == "bridge" || base.join("bridge").is_dir() { ("bridges","Bridge") }
            else if vlan { ("vlans","VLAN") }
            else if base.join("wireless").is_dir() || base.join("phy80211").exists() { ("wireless","Wireless") }
            else if base.join("device").exists() && name != "lo" { ("ethernet","Ethernet") }
            else { ("other","Other") };
        let mut addresses = Vec::new();
        let mut dynamic = Vec::new();
        for addr in array(&item["addr_info"]) {
            let ip = strval(addr,"local");
            let Some(prefix) = addr["prefixlen"].as_u64() else {continue;};
            if !matches!(strval(addr,"family"), "inet" | "inet6") { continue; }
            let value = format!("{ip}/{prefix}");
            if value.parse::<IpNet>().is_err() { continue; }
            if strval(addr,"family") == "inet" && (addr["dynamic"].as_bool() == Some(true) ||
                array(&addr["flags"]).iter().any(|v| v.as_str() == Some("dynamic"))) { dynamic.push(value.clone()); }
            addresses.push(value);
        }
        let managed = [format!("05-router-manager-interface-{name}.network"),
            format!("05-router-manager-{name}.netdev"),format!("05-router-manager-{name}.network")]
            .iter().any(|n| networkd.join(n).exists());
        let state = item["operstate"].as_str().unwrap_or("unknown").to_ascii_lowercase();
        Some(json!({"name":name,"type":label,"category":category,"operstate":state,
            "addresses":addresses,"dynamic_ipv4_addresses":dynamic,"mtu":item["mtu"],"speed":"—",
            "parent":if vlan { item["link"].clone() } else { Value::Null },
            "vlan_id":if vlan { item["linkinfo"]["info_data"]["id"].clone() } else { Value::Null },
            "kind":if kind.is_empty() { item["link_type"].as_str().unwrap_or("unknown") } else { kind },
            "managed_by_app":managed}))
    }).collect()
}
pub async fn interfaces() -> Result<Vec<Value>> {
    let raw = cmd_json("ip",&["-j","-details","address","show"]).await?;
    if !raw.is_array() { return Err(Error::internal("ip returned a non-array")); }
    Ok(interface_rows(&raw,Path::new("/sys/class/net"),Path::new(NETWORKD)))
}
pub fn bridges(items: Vec<Value>) -> Vec<Value> {
    items.into_iter().filter_map(|mut v| {
        if strval(&v,"category") != "bridges" { return None; }
        let base = Path::new("/sys/class/net").join(strval(&v,"name"));
        let mut members: Vec<_> = fs::read_dir(base.join("brif")).into_iter().flatten().flatten()
            .filter_map(|e| e.file_name().into_string().ok()).collect();
        members.sort();
        v["members"] = json!(members);
        let s = read_trim(base.join("bridge/stp_state"));
        v["stp_enabled"] = if s.is_empty() {Value::Null} else {json!(s == "1")};
        Some(v)
    }).collect()
}

pub fn neighbors_from(raw: &Value, root: &Value) -> Vec<Value> {
    let mut latest = BTreeMap::new();
    for n in array(raw) {
        let (Ok(ip),Some(m)) = (strval(n,"dst").parse::<IpAddr>(), mac(strval(n,"lladdr"))) else {continue;};
        let state = n.get("state").or_else(||n.get("nud"));
        let s = match state {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
            Some(Value::String(s)) => s.clone(),
            _ => String::new()
        };
        if s.split(", ").any(|s| matches!(s.to_ascii_uppercase().as_str(),"FAILED"|"INCOMPLETE")) {continue;}
        let iface = strval(n,"dev");
        latest.insert((iface.to_owned(),ip),json!({"ip":ip.to_string(),"mac":m,"interface":iface,"state":s,"alias_hostname":alias(root,&m)}));
    }
    latest.into_values().collect()
}
pub async fn neighbors(root: &Value) -> Vec<Value> {
    match cmd_json("ip", &["-j","neigh","show"]).await {
        Ok(raw)=>neighbors_from(&raw,root),
        Err(e)=>{ eprintln!("Neighbor query failed: {}",e.message); Vec::new() }
    }
}
// Kea's compacted snapshot precedes the append-only live journal. A newer
// expired/reclaimed row suppresses the earlier active record before filtering.
pub fn lease_rows(paths: &[PathBuf], now: u64) -> Vec<Value> {
    let mut latest = BTreeMap::<Ipv4Addr,(u64,u64,String,String)>::new();
    for p in paths {
        let mut reader = match csv::ReaderBuilder::new().flexible(true).from_path(p) {
            Ok(r)=>r, Err(e)=>{if p.exists(){eprintln!("Kea lease file {}: {e}",p.display());} continue;}
        };
        let Ok(headers) = reader.headers().cloned() else {continue;};
        let col = |key: &str| headers.iter().position(|h|h == key);
        for row in reader.records().filter_map(std::result::Result::ok) {
            let get = |key: &str| col(key).and_then(|i|row.get(i)).unwrap_or("");
            let Ok(ip) = get("address").trim().parse::<Ipv4Addr>() else {continue;};
            let expire = if get("expire").is_empty(){0}else{let Ok(n)=get("expire").parse::<u64>() else {continue;};n};
            let state = if get("state").is_empty(){0}else{let Ok(n)=get("state").parse::<u64>() else {continue;};n};
            latest.insert(ip,(expire,state,get("hwaddr").to_owned(),get("hostname").to_owned()));
        }
    }
    latest.into_iter().filter_map(|(ip,(expire,state,mac,hostname))| {
        (state == 0 && expire > now).then(|| json!({"address":ip.to_string(),"mac":mac,
          "hostname":if hostname.is_empty(){"—"}else{&hostname},"expires_at":expire,"remaining_seconds":expire-now}))
    }).collect()
}
pub fn leases(root: &Value) -> Vec<Value> {
    if root["kea_dhcp"]["enabled"].as_bool()!=Some(true) {return Vec::new();}
    lease_rows(&[PathBuf::from(format!("{LEASES}.2")),PathBuf::from(LEASES)],auth::now())
}
pub type Networks = BTreeMap<String,BTreeSet<IpNet>>;
pub fn networks(items: &[Value]) -> (Networks,BTreeSet<IpAddr>) {
    let mut networks = Networks::new();
    let mut local = BTreeSet::new();
    for iface in items {
        let name = strval(iface,"name");
        for address in array(&iface["addresses"]).iter().filter_map(Value::as_str) {
            if let Ok(net) = address.parse::<IpNet>() {
                let ip = net.addr();
                local.insert(ip);
                if name != "lo" && !ip.is_loopback() && !ip.is_unspecified() {
                    networks.entry(name.to_owned()).or_default().insert(net.trunc());
                }
            }
        }
    }
    (networks,local)
}
pub async fn wifi_stations() -> BTreeMap<String,BTreeSet<String>> {
    let mut stations = BTreeMap::<String,BTreeSet<String>>::new();
    let Ok(raw) = cmd("iw",&["dev"]).await else{return stations;};
    let mut interface = "";
    let mut aps = BTreeSet::new();
    for line in raw.lines() {
        let fields:Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["Interface",name] if valid_name(name)=>interface=name,
            ["type","AP"] if !interface.is_empty()=>{aps.insert(interface.to_owned());},
            [p,..] if p.starts_with("phy#")=>interface="",
            _=>()
        }
    }
    for ap in aps {
        if let Ok(raw)=cmd("iw",&["dev",&ap,"station","dump"]).await {
            for line in raw.lines() {
                if let Some(m)=line.strip_prefix("Station ").and_then(|s|s.split_whitespace().next()).and_then(mac) {
                    stations.entry(m).or_default().insert(ap.clone());
                }
            }
        }
    }
    stations
}
pub fn merge_neighbors(mut rows:Vec<Value>, leases:&[Value], items:&[Value], root:&Value, wifi:&BTreeMap<String,BTreeSet<String>>) -> Vec<Value> {
    let (nets,_) = networks(items);
    for row in &mut rows {row["source"]=json!("ARP");row["hostname"]=json!("");}
    for lease in leases {
        let ip=strval(lease,"address");
        let m=mac(strval(lease,"mac")).unwrap_or_default();
        let hostname=match strval(lease,"hostname") {"—"=>"",s=>s};
        let mut matched=false;
        for row in &mut rows {
            if strval(row,"ip")==ip && !m.is_empty() && strval(row,"mac")==m {
                row["source"]=json!("ARP + DHCP");row["hostname"]=json!(hostname);matched=true;
            }
        }
        if !matched {
            let Ok(addr)=ip.parse::<IpAddr>() else {continue;};
            let names:Vec<_>=nets.iter().filter(|(_,p)|p.iter().any(|n|n.contains(&addr))).map(|(n,_)|n.as_str()).collect();
            let iface=if names.len()==1 {names[0]}else{"DHCP (interface unknown)"};
            rows.push(json!({"ip":ip,"mac":if m.is_empty(){strval(lease,"mac")}else{&m},
                "alias_hostname":alias(root,&m),"hostname":hostname,"interface":iface,"state":"ACTIVE LEASE","source":"DHCP"}));
        }
    }
    for row in &mut rows {
        if let Some(aps)=wifi.get(strval(row,"mac")) {
            row["source"]=json!(format!("{} + Wi-Fi ({})",strval(row,"source"),aps.iter().cloned().collect::<Vec<_>>().join(", ")));
        }
    }
    rows.sort_by_key(|n|(strval(n,"interface").to_owned(),strval(n,"ip").parse::<IpAddr>().ok(),strval(n,"source").to_owned()));
    rows
}
pub async fn logs(n:u32)->Result<Vec<String>> {
    let n=n.clamp(1,500).to_string();
    Ok(cmd("journalctl",&["--no-pager","-n",&n,"-o","short-iso"]).await?.lines()
        .filter(|s|!s.trim().is_empty()).map(str::to_owned).collect())
}
pub fn cpu_usage(previous:&std::sync::Mutex<Option<(u64,u64)>>)->f64 {
    let raw=read_trim("/proc/stat");
    let values:Vec<u64>=raw.lines().next().unwrap_or("").split_whitespace().skip(1).take(8).filter_map(|s|s.parse().ok()).collect();
    if values.len()!=8{return 0.0;}
    let total=values.iter().sum::<u64>();let idle=values[3]+values[4];
    let mut guard=previous.lock().unwrap_or_else(|e|e.into_inner());
    let old=guard.replace((total,idle));
    if let Some((t,i))=old {
        let delta=total.saturating_sub(t);
        if delta>0{return (1000.0*(1.0-idle.saturating_sub(i).min(delta) as f64/delta as f64)).round()/10.0;}
    }
    0.0
}
// DHCP can legitimately assign an RFC1918 or carrier-grade NAT address.
// Ignore non-host addresses even when they have a finite/dynamic lifetime.
fn usable_wan_ipv4(ip: Ipv4Addr) -> bool {
    let [a,b,_,_] = ip.octets();
    a != 0 && a != 127 && a < 224 && !(a == 169 && b == 254)
}
// Ipv4Addr::is_global is not stable on all supported Rust toolchains.
fn public_wan_ipv4(ip: Ipv4Addr) -> bool {
    let [a,b,c,d] = ip.octets();
    usable_wan_ipv4(ip) && !ip.is_private()
        && !(a == 100 && (64..=127).contains(&b)) // shared address space (CGNAT)
        && !(a == 192 && b == 0 && c == 0 && !matches!(d,9|10))
        && !(a == 192 && b == 0 && c == 2) // documentation
        && !(a == 192 && b == 88 && c == 99) // deprecated 6to4 relay
        && !(a == 198 && matches!(b,18|19)) // benchmarking
        && !(a == 198 && b == 51 && c == 100) // documentation
        && !(a == 203 && b == 0 && c == 113) // documentation
}
// Use only addresses currently assigned to this interface. Do not use a
// configured but absent address, or an unrelated static private address.
fn wan_ipv4(iface: &Value) -> Option<(&str, &'static str)> {
    let assigned = array(&iface["addresses"]);
    let dynamic = array(&iface["dynamic_ipv4_addresses"]);
    assigned.iter().filter_map(Value::as_str).filter_map(|address| {
        let ip = address.parse::<ipnet::Ipv4Net>().ok()?.addr();
        if !usable_wan_ipv4(ip) { return None; }
        let dhcp = dynamic.iter().any(|v|v.as_str()==Some(address));
        let public = public_wan_ipv4(ip);
        // Public DHCP first, then another DHCP WAN lease, then public static.
        let (rank,source) = match (dhcp,public) {
            (true,true) => (0,"DHCP"),
            (true,false) => (1,"DHCP"),
            (false,true) => (2,"Public"),
            (false,false) => return None,
        };
        Some((rank,address,source))
    }).min_by_key(|(rank,_,_)|*rank).map(|(_,address,source)|(address,source))
}
// Prefer the lowest-metric live IPv4 default route; use conventional WAN
// names only if no eligible default-route device is available.
fn wan_interface<'a>(items: &'a [Value], routes: &Value) -> Option<&'a Value> {
    let routed = array(routes).iter().filter_map(|r| {
        if !matches!(strval(r,"type"),""|"unicast") ||
            array(&r["flags"]).iter().any(|f|matches!(f.as_str(),Some("linkdown"|"dead"))) {
            return None;
        }
        let dev = strval(r,"dev");
        let iface = items.iter().find(|n| dev != "lo" && !dev.is_empty() && strval(n,"name")==dev)?;
        Some((r["metric"].as_u64().unwrap_or(0),iface))
    }).min_by_key(|(metric,_)|*metric).map(|(_,iface)|iface);
    routed.or_else(|| items.iter().filter(|n|strval(n,"name").starts_with("wan"))
        .min_by_key(|n| {
            let priority = match strval(n,"name") {"wan0.12"=>0,"wan0"=>1,_=>2};
            (wan_ipv4(n).is_none(),strval(n,"operstate")!="up",priority)
        }))
}

pub async fn dashboard(previous:&std::sync::Mutex<Option<(u64,u64)>>)->Result<Value> {
    let items=interfaces().await?;let root=read_config()?;
    let (arp,wifi,events,routes)=tokio::join!(neighbors(&root),wifi_stations(),logs(4),
        cmd_json("ip",&["-j","-4","route","show","default"]));
    let rows=merge_neighbors(arp,&leases(&root),&items,&root,&wifi);
    let clients=rows.iter().filter(|n|strval(n,"interface")=="lan0"||
        (strval(n,"interface")=="DHCP (interface unknown)"&&strval(n,"source").contains("DHCP")))
        .map(|n|{let m=strval(n,"mac"); if m.is_empty(){format!("ip:{}",strval(n,"ip"))}else{format!("mac:{m}")}})
        .collect::<BTreeSet<_>>().len();
    let wan=wan_interface(&items,&routes.unwrap_or(Value::Null));
    let name=wan.map(|n|strval(n,"name"));
    let counter=|key:&str| name.map(|n|read_trim(Path::new("/sys/class/net").join(n).join("statistics").join(key)).parse::<u64>().unwrap_or(0)).unwrap_or(0);
    let selected=wan.and_then(wan_ipv4);
    let address=selected.map(|(a,_)|a);
    let address_source=selected.map(|(_,source)|source);
    let kernel=read_trim("/proc/sys/kernel/osrelease");
    Ok(json!({"internet":{"connected":wan.is_some_and(|n|strval(n,"operstate")=="up"),"address":address,"address_source":address_source,"interface":name},
      "clients":clients,"neighbors":rows,"traffic":{"interface":name,"rx_bytes":counter("rx_bytes"),
      "tx_bytes":counter("tx_bytes"),"download":"—","upload":"—"},
      "system":{"hostname":hostname(),"os":format!("Linux-{kernel}"),"kernel":kernel,"cpu_percent":cpu_usage(previous)},
      "interfaces":items,"recent_events":events.unwrap_or_default()}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wan_prefers_live_dhcp_over_static_management() {
        let iface=json!({"addresses":["192.168.1.5/24","8.8.4.4/24","9.9.9.9/24","2001:db8::1/64"],
            "dynamic_ipv4_addresses":["9.9.9.9/24"]});
        assert_eq!(wan_ipv4(&iface),Some(("9.9.9.9/24","DHCP")));
        let private_dhcp=json!({"addresses":["192.168.1.5/24","100.64.1.2/24"],
            "dynamic_ipv4_addresses":["100.64.1.2/24"]});
        assert_eq!(wan_ipv4(&private_dhcp),Some(("100.64.1.2/24","DHCP")));
        let multiple=json!({"addresses":["10.1.2.3/24","9.9.9.9/24"],
            "dynamic_ipv4_addresses":["10.1.2.3/24","9.9.9.9/24"]});
        assert_eq!(wan_ipv4(&multiple),Some(("9.9.9.9/24","DHCP")));
    }
    #[test]
    fn wan_public_static_or_no_address() {
        let iface=json!({"addresses":["192.168.1.5/24","8.8.4.4/24"],
            "dynamic_ipv4_addresses":["9.9.9.9/24"]});
        assert_eq!(wan_ipv4(&iface),Some(("8.8.4.4/24","Public")));
        let private=json!({"addresses":["192.168.1.5/24","10.0.0.1/8","172.16.0.1/12",
            "100.64.1.2/24","169.254.1.1/16","198.18.1.1/24","203.0.113.1/24",
            "127.0.0.1/8","0.0.0.0/32","224.0.0.1/32","240.0.0.1/24","2001:db8::1/64"],
            "dynamic_ipv4_addresses":["169.254.1.1/16"]});
        assert_eq!(wan_ipv4(&private),None);
        assert_eq!(wan_ipv4(&json!({})),None);
    }
    #[test]
    fn wan_default_route_and_named_fallback() {
        let items=vec![
            json!({"name":"wan0.12","operstate":"up","addresses":["192.168.1.5/24"]}),
            json!({"name":"wan0","operstate":"up","addresses":["9.9.9.9/24"]}),
            json!({"name":"enp1s0","operstate":"up","addresses":["8.8.4.4/24"],
                "dynamic_ipv4_addresses":["8.8.4.4/24"]}),
        ];
        let routes=json!([{"dev":"wan0","metric":200},{"dev":"enp1s0","metric":100},
            {"dev":"wan0.12","metric":50,"flags":["linkdown"]},{"dev":"missing","metric":1}]);
        assert_eq!(wan_interface(&items,&routes).map(|v|strval(v,"name")),Some("enp1s0"));
        assert_eq!(wan_interface(&items,&json!([])).map(|v|strval(v,"name")),Some("wan0"));
        assert_eq!(wan_interface(&items,&json!([{"dev":"wan0.12"}])).map(|v|strval(v,"name")),Some("wan0.12"));
        assert!(wan_interface(&items[2..],&json!([])).is_none());
    }
    #[test]
    fn neighbors_keep_interfaces_and_last_ip() {
        let rows=neighbors_from(&json!([
          {"dst":"192.0.2.5","lladdr":"aa:bb:cc:dd:ee:01","dev":"lan0","state":["STALE"]},
          {"dst":"192.0.2.5","lladdr":"aa:bb:cc:dd:ee:02","dev":"lan0","state":["REACHABLE"]},
          {"dst":"192.0.2.5","lladdr":"aa:bb:cc:dd:ee:02","dev":"dmz0","state":["REACHABLE"]},
          {"dst":"192.0.2.6","lladdr":"aa:bb:cc:dd:ee:03","dev":"lan0","state":["FAILED"]}
        ]),&json!({"dhcp_lease_aliases":{"aa:bb:cc:dd:ee:02":"Laptop"}}));
        assert_eq!(rows.len(),2);assert!(rows.iter().all(|r|r["alias_hostname"]=="Laptop"));
    }
    #[test]
    fn newer_lease_invalidates_snapshot() {
        let dir=std::env::temp_dir().join(format!("router-lease-test-{}",std::process::id()));
        fs::create_dir_all(&dir).unwrap();let a=dir.join("a");let b=dir.join("b");
        fs::write(&a,"address,hwaddr,expire,state,hostname\n192.0.2.5,aa:bb:cc:dd:ee:01,4000,0,old\n192.0.2.6,aa:bb:cc:dd:ee:03,4000,0,active\n").unwrap();
        fs::write(&b,"address,hwaddr,expire,state,hostname\n192.0.2.5,aa:bb:cc:dd:ee:01,4000,2,old\n").unwrap();
        let rows=lease_rows(&[a,b],1000);assert_eq!(rows.len(),1);assert_eq!(rows[0]["address"],"192.0.2.6");
        fs::remove_dir_all(dir).unwrap();
    }
}
