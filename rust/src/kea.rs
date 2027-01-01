//! Kea DHCPv4 config, HA and token-authenticated HTTPS synchronization.
use crate::{Error,Result,store::{self as s,Txn},monitor::{self as m,strval,array}};
use serde_json::{json,Value};
use ipnet::{IpNet,Ipv4Net};
use std::{collections::BTreeSet,net::{Ipv4Addr,IpAddr},path::Path,time::Duration};
use sha2::{Digest,Sha256};
use subtle::ConstantTimeEq;
pub const PATH:&str="/etc/kea/kea-dhcp4.conf";
const TOKEN:&str="/etc/router-manager/kea-sync.token";
const SHARED:[&str;10]=["networks","enabled","subnet","pool_start","pool_end","router","dns_servers","domain_name","valid_lifetime","reservations"];
pub fn backup(c:&Value)->bool{c["ha_enabled"].as_bool()==Some(true)&&strval(c,"ha_role")=="backup"}
fn ipv4(v:&str)->Result<Ipv4Addr>{v.trim().parse().map_err(|_|Error::bad("Invalid IPv4 address"))}
fn unicast(a:Ipv4Addr)->bool{!a.is_multicast()&&!a.is_unspecified()&&!a.is_loopback()&&!a.is_link_local()&&!a.is_broadcast()}
fn domain(v:&str)->bool{v.len()<=253&&v.split('.').all(|l|!l.is_empty()&&l.len()<=63&&l.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')&&l.as_bytes()[0].is_ascii_alphanumeric()&&l.as_bytes()[l.len()-1].is_ascii_alphanumeric())}
fn network(raw:&Value,enabled:bool)->Result<Value>{
    s::object(raw)?;
    let interface=raw["interface"].as_str().unwrap_or("lan0");s::check_name(interface)?;
    let lease=if raw["valid_lifetime"].is_null(){86400}else{raw["valid_lifetime"].as_u64().filter(|x|(300..=604800).contains(x)).ok_or_else(||Error::bad("Lease lifetime must be 300 seconds–7 days"))?};
    if !enabled&&["subnet","pool_start","pool_end","router"].iter().all(|k|strval(raw,k).is_empty()){
        return Ok(json!({"interface":interface,"subnet":"","pool_start":"","pool_end":"","router":"","dns_servers":[],"domain_name":null,"valid_lifetime":lease,"reservations":[]}));
    }
    let subnet=strval(raw,"subnet").parse::<Ipv4Net>().map_err(|_|Error::bad("Invalid DHCP subnet"))?.trunc();
    if subnet.prefix_len()>30{return Err(Error::bad("DHCP needs two usable hosts"));}
    let start=ipv4(strval(raw,"pool_start"))?;let end=ipv4(strval(raw,"pool_end"))?;let router=ipv4(strval(raw,"router"))?;
    let usable=|ip:Ipv4Addr|subnet.contains(&ip)&&ip!=subnet.network()&&ip!=subnet.broadcast();
    if !usable(start)||!usable(end)||!usable(router)||start>end||(start<=router&&router<=end){return Err(Error::bad("Invalid DHCP pool/router addresses"));}
    let mut dns=Vec::new();
    if array(&raw["dns_servers"]).len()>3{return Err(Error::bad("Maximum three DNS servers"));}
    for d in array(&raw["dns_servers"]){let x=ipv4(d.as_str().ok_or_else(||Error::bad("Invalid DNS address"))?)?.to_string();if !dns.contains(&x){dns.push(x);}}
    let mut reservations=Vec::new();let mut ips=BTreeSet::new();let mut macs=BTreeSet::new();
    if array(&raw["reservations"]).len()>4096{return Err(Error::bad("Too many DHCP reservations"));}
    for r in array(&raw["reservations"]){
        let ip=ipv4(strval(r,"ip_address"))?;let mac=m::mac(strval(r,"hw_address")).ok_or_else(||Error::bad("Invalid reservation MAC"))?;
        if !usable(ip)||ip==router||(start<=ip&&ip<=end)||!ips.insert(ip)||!macs.insert(mac.clone()){return Err(Error::bad("Invalid or duplicate DHCP reservation (must be outside pool)"));}
        let host=strval(r,"hostname").trim();
        if !host.is_empty()&&!domain(host){return Err(Error::bad("Invalid reservation hostname"));}
        reservations.push(json!({"ip_address":ip.to_string(),"hw_address":mac,"hostname":if host.is_empty(){None}else{Some(host)}}));
    }
    let d=strval(raw,"domain_name").trim();if !d.is_empty()&&!domain(d){return Err(Error::bad("Invalid DNS domain"));}
    Ok(json!({"interface":interface,"subnet":subnet.to_string(),"pool_start":start.to_string(),"pool_end":end.to_string(),
        "router":router.to_string(),"dns_servers":dns,"domain_name":if d.is_empty(){None}else{Some(d)},"valid_lifetime":lease,"reservations":reservations}))
}
pub fn normalize(raw:&Value)->Result<Value>{
    s::object(raw)?;
    let enabled=raw["enabled"].as_bool().unwrap_or(true);
    let multi=raw.get("networks").filter(|v|!v.is_null());
    let mut networks=Vec::new();let mut seen=Vec::<Ipv4Net>::new();let mut interfaces=Vec::<String>::new();
    if let Some(multi)=multi{
        let a=multi.as_array().ok_or_else(||Error::bad("Invalid DHCP networks"))?;
        if a.len()>128||(enabled&&a.is_empty()){return Err(Error::bad("Invalid number of DHCP networks"));}
        for n in a{
            let n=network(n,enabled)?;
            if let Ok(net)=strval(&n,"subnet").parse::<Ipv4Net>(){
                if seen.iter().any(|p|p.contains(&net.network())||net.contains(&p.network())){return Err(Error::bad("DHCP subnets overlap"));}
                seen.push(net);
            }
            networks.push(n);
        }
        if !array(&raw["interfaces"]).is_empty(){
            for v in array(&raw["interfaces"]){let name=v.as_str().ok_or_else(||Error::bad("Invalid DHCP interface"))?;s::check_name(name)?;if !interfaces.iter().any(|i|i==name){interfaces.push(name.to_owned());}}
        }else{for n in &networks{let i=strval(n,"interface").to_owned();if !interfaces.contains(&i){interfaces.push(i);}}}
        if interfaces.is_empty()||networks.iter().any(|n|!interfaces.iter().any(|i|i==strval(n,"interface"))){return Err(Error::bad("Every DHCP network requires a listening interface"));}
    }
    let mut out=if multi.is_some(){
        networks.first().cloned().unwrap_or(network(&json!({"interface":interfaces.first().map(String::as_str).unwrap_or("lan0")}),false)?)
    }else{network(raw,enabled)?};
    let ha=raw["ha_enabled"].as_bool().unwrap_or(false);
    if ha&&!enabled{return Err(Error::bad("Enable DHCP before enabling HA"));}
    let role=if ha{raw["ha_role"].as_str().unwrap_or("primary")}else{"primary"};
    if !matches!(role,"primary"|"backup"){return Err(Error::bad("Invalid DHCP HA role"));}
    let peer=if ha{let ip=ipv4(strval(raw,"ha_peer_ip"))?;if !unicast(ip){return Err(Error::bad("Invalid HA peer address"));}ip.to_string()}else{String::new()};
    let interval=raw["sync_interval"].as_u64().unwrap_or(60);if !matches!(interval,30|60|300){return Err(Error::bad("Sync frequency must be 30, 60 or 300 seconds"));}
    out["enabled"]=json!(enabled);out["ha_enabled"]=json!(ha);out["ha_role"]=json!(role);out["ha_peer_ip"]=json!(peer);
    out["sync_enabled"]=json!(ha&&role=="backup");out["sync_peer_url"]=json!(if ha&&role=="backup"{peer.as_str()}else{""});out["sync_interval"]=json!(interval);
    if multi.is_some(){out["networks"]=json!(networks);out["interfaces"]=json!(interfaces);}
    Ok(out)
}
pub fn default_config(items:&[Value])->Value{
    let chosen=items.iter().find(|i|strval(i,"name")=="lan0").or_else(||items.iter().find(|i|strval(i,"name")!="lo"));
    let name=chosen.map(|i|strval(i,"name")).unwrap_or("lan0");
    let mut cfg=json!({"interface":name,"enabled":false,"subnet":"","pool_start":"","pool_end":"","router":"","dns_servers":[],"domain_name":null,"valid_lifetime":86400,
        "reservations":[],"ha_enabled":false,"ha_role":"primary","ha_peer_ip":"","sync_enabled":false,"sync_peer_url":"","sync_interval":60});
    if let Some(net)=chosen.and_then(|i|array(&i["addresses"]).iter().filter_map(Value::as_str).find_map(|a|a.parse::<Ipv4Net>().ok())).filter(|n|n.prefix_len()<=30){
        let start=u32::from(net.network())+1;let end=u32::from(net.broadcast())-1;let router=u32::from(net.addr());
        let (a,b)=if router==end{(start,end-1)}else if router>=start&&router<end{(router+1,end)}else{(start,end)};
        if a<=b{cfg["subnet"]=json!(net.trunc().to_string());cfg["pool_start"]=json!(Ipv4Addr::from(a).to_string());cfg["pool_end"]=json!(Ipv4Addr::from(b).to_string());cfg["router"]=json!(net.addr().to_string());cfg["dns_servers"]=json!([net.addr().to_string()]);}
    }cfg
}
pub async fn local_ip(c:&Value,root:&Value)->Result<String>{
    let name=strval(c,"interface");s::check_name(name)?;
    let raw=m::cmd_json("ip",&["-j","-4","addr","show","dev",name]).await?;
    let vip:BTreeSet<_>=array(&root["floating_ips"]).iter().filter(|v|strval(v,"interface")==name)
        .filter_map(|v|strval(v,"address").parse::<IpNet>().ok().map(|a|a.addr())).collect();
    let mut eligible=BTreeSet::new();
    for link in array(&raw){for a in array(&link["addr_info"]){
        if strval(a,"family")!="inet"||strval(a,"scope")!="global"||a["dynamic"].as_bool()==Some(true)||array(&a["flags"]).iter().any(|v|v.as_str()==Some("dynamic")){continue;}
        if let Ok(ip)=strval(a,"local").parse::<Ipv4Addr>(){if unicast(ip)&&!vip.contains(&IpAddr::V4(ip)){eligible.insert(ip);}}
    }}
    if eligible.len()!=1{return Err(Error::bad(format!("HA requires exactly one permanent IPv4 address on {name}; found {}",eligible.len())));}
    let ip=eligible.into_iter().next().unwrap().to_string();
    if ip==strval(c,"ha_peer_ip"){return Err(Error::bad("Peer equals local IP"));}
    Ok(ip)
}
fn hook(name:&str)->Result<String>{
    for dir in ["/usr/lib/kea/hooks","/usr/lib/x86_64-linux-gnu/kea/hooks","/usr/lib/aarch64-linux-gnu/kea/hooks","/usr/local/lib/kea/hooks"]{
        let p=Path::new(dir).join(name);if p.is_file(){return Ok(p.to_string_lossy().into_owned());}
    }Err(Error::bad(format!("Kea hook {name} not installed")))
}
pub fn render(c:&Value,ha:Option<(&str,&str,&str)>)->Result<Value>{
    let lifetime=c["valid_lifetime"].as_u64().unwrap_or(86400);
    let multi=c["networks"].is_array();
    let networks=if multi{array(&c["networks"]).to_vec()}else{vec![c.clone()]};
    let mut subnets=Vec::new();let mut ids=BTreeSet::new();
    for n in networks{
        let subnet=strval(&n,"subnet");
        let id=if multi{(crc32fast::hash(subnet.as_bytes())&0x7fffffff).max(1)}else{1};
        if !ids.insert(id){return Err(Error::bad("DHCP subnet ID collision"));}
        let mut options=vec![json!({"name":"routers","data":n["router"]})];
        let dns=array(&n["dns_servers"]).iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
        if !dns.is_empty(){options.push(json!({"name":"domain-name-servers","data":dns}));}
        if let Some(d)=n["domain_name"].as_str(){options.push(json!({"name":"domain-name","data":d}));}
        let reservations=array(&n["reservations"]).iter().map(|r|{
            let mut v=json!({"ip-address":r["ip_address"],"hw-address":r["hw_address"]});if let Some(h)=r["hostname"].as_str(){v["hostname"]=json!(h);}v
        }).collect::<Vec<_>>();
        let mut v=json!({"id":id,"subnet":subnet,"pools":[{"pool":format!("{} - {}",strval(&n,"pool_start"),strval(&n,"pool_end"))}],"reservations":reservations,"option-data":options});
        if multi{v["interface"]=n["interface"].clone();v["valid-lifetime"]=n["valid_lifetime"].clone();}
        subnets.push(v);
    }
    let interfaces=if multi{c["interfaces"].clone()}else{json!([c["interface"]])};
    let mut dhcp=json!({"interfaces-config":{"interfaces":interfaces},"lease-database":{"type":"memfile","persist":true,"name":"/var/lib/kea/kea-leases4.csv"},
        "valid-lifetime":lifetime,"renew-timer":lifetime/2,"rebind-timer":lifetime*7/8,"authoritative":false,"subnet4":subnets});
    if let Some((local,lease_hook,ha_hook))=ha{
        let peer=strval(c,"ha_peer_ip");let primary=strval(c,"ha_role")=="primary";
        dhcp["control-socket"]=json!({"socket-type":"http","socket-address":local,"socket-port":8001});
        dhcp["hooks-libraries"]=json!([{"library":lease_hook},{"library":ha_hook,"parameters":{"high-availability":[{"this-server-name":if primary{"primary"}else{"standby"},
            "mode":"hot-standby","heartbeat-delay":10000,"max-response-delay":60000,"max-ack-delay":10000,"max-unacked-clients":10,"peers":[
                {"name":"primary","url":format!("http://{}:8000/",if primary{local}else{peer}),"role":"primary"},
                {"name":"standby","url":format!("http://{}:8000/",if primary{peer}else{local}),"role":"standby"}]}]}}]);
    }Ok(json!({"Dhcp4":dhcp}))
}
pub async fn unit()->Option<String>{
    for u in ["kea-dhcp4-server.service","kea-dhcp4.service"]{
        if s::command("systemctl",&["show","-p","LoadState","--value",u]).await.is_ok_and(|v|!v.trim().is_empty()&&v.trim()!="not-found"){return Some(u.to_owned());}
    }None
}
pub struct Prepared{pub unit:Option<String>,bytes:Option<Vec<u8>>}
pub async fn preflight(c:&Value,root:&Value)->Result<Prepared>{
    let c=normalize(c)?;let unit=unit().await;
    if c["enabled"].as_bool()!=Some(true){return Ok(Prepared{unit,bytes:None});}
    if unit.is_none(){return Err(Error::unavailable("Kea DHCP service not installed"));}
    let document=if c["ha_enabled"].as_bool()==Some(true){
        let local=local_ip(&c,root).await?;let lease=hook("libdhcp_lease_cmds.so")?;let ha=hook("libdhcp_ha.so")?;
        render(&c,Some((&local,&lease,&ha)))?
    }else{render(&c,None)?};
    let mut bytes=serde_json::to_vec_pretty(&document).map_err(s::io)?;bytes.push(b'\n');
    let candidate=s::temp_config(Path::new("/etc/kea"),&bytes,0o644)?;
    s::command("kea-dhcp4",&["-t",candidate.path().to_str().ok_or_else(||Error::internal("Invalid candidate path"))?]).await
        .map_err(|e|Error::bad(format!("Generated Kea configuration failed validation (live configuration unchanged): {}",e.message)))?;
    Ok(Prepared{unit,bytes:Some(bytes)})
}
pub async fn install(tx:&mut Txn,p:&Prepared)->Result<()>{
    if let Some(bytes)=&p.bytes{
        let u=p.unit.as_ref().ok_or_else(||Error::unavailable("Kea service not installed"))?;
        let changed=std::fs::read(PATH).ok().as_deref()!=Some(bytes.as_slice());
        let active=s::unit_state(u).await;
        if changed{tx.write(Path::new(PATH),bytes,0o644)?;}
        if changed||!active.0||!active.1{s::service(u,true).await?;}
    }else if let Some(u)=&p.unit{if s::unit_state(u).await!=(false,false){s::service(u,false).await?;}}
    Ok(())
}
pub fn shared(c:&Value)->Value{
    let mut map=serde_json::Map::new();for k in SHARED{if let Some(v)=c.get(k){map.insert(k.to_owned(),v.clone());}}Value::Object(map)
}
pub fn hash(c:&Value)->String{hex::encode(Sha256::digest(serde_json::to_vec(c).unwrap_or_default()))}
fn token()->Option<String>{
    let t=m::read_trim(TOKEN);
    (t.len()>=32&&t.len()<=4096&&t.bytes().all(|c|c.is_ascii_graphic())).then_some(t)
}
pub fn export(root:&Value,auth:&str)->Result<Value>{
    let t=token().ok_or_else(||Error::new(axum::http::StatusCode::UNAUTHORIZED,"Unauthorized"))?;
    let expected=format!("Bearer {t}");
    if !bool::from(expected.as_bytes().ct_eq(auth.as_bytes())){return Err(Error::new(axum::http::StatusCode::UNAUTHORIZED,"Unauthorized"));}
    let c=normalize(&root["kea_dhcp"])?;
    if c["enabled"].as_bool()!=Some(true)||c["ha_enabled"].as_bool()!=Some(true)||backup(&c){return Err(Error::new(axum::http::StatusCode::CONFLICT,"This router is not an enabled HA primary"));}
    let shared=shared(&c);Ok(json!({"config":shared,"sha256":hash(&shared)}))
}
// Trust only the explicitly provisioned primary CA bundle. No public-root,
// HTTP, proxy, redirect or invalid-certificate fallback is permitted.
const PEER_CA:&str="/etc/router-manager/kea-sync-ca.pem";
fn sync_client(ca:&[u8])->Result<reqwest::Client>{
    let roots=reqwest::Certificate::from_pem_bundle(ca).map_err(|_|Error::bad("Invalid Kea primary CA certificate bundle"))?;
    if roots.is_empty(){return Err(Error::bad("Empty Kea primary CA certificate bundle"));}
    let mut builder=reqwest::Client::builder().https_only(true).tls_built_in_root_certs(false)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(8));
    for root in roots{builder=builder.add_root_certificate(root);}
    builder.build().map_err(s::io)
}
pub async fn fetch(c:&Value)->Result<Value>{
    let ip=ipv4(strval(c,"ha_peer_ip"))?;if !unicast(ip){return Err(Error::bad("Invalid primary address"));}
    let auth=token().ok_or_else(||Error::bad("Missing or invalid Kea sync token"))?;
    let ca=std::fs::read(PEER_CA).map_err(|_|Error::bad(format!("Install the primary router's verified CA certificate at {PEER_CA}")))?;
    let client=sync_client(&ca)?;
    let mut r=client.get(format!("https://{ip}/api/kea/config/export")).bearer_auth(auth).send().await
        .map_err(|e|Error::unavailable(format!("Kea HTTPS fetch failed: {e}; check primary certificate, peer IP and TCP 443")))?;
    if r.status()!=reqwest::StatusCode::OK{return Err(Error::unavailable(format!("Primary export HTTP {}",r.status())));}
    let mut data=Vec::new();while let Some(chunk)=r.chunk().await.map_err(s::io)?{
        if data.len()+chunk.len()>256*1024{return Err(Error::bad("DHCP export too large"));}data.extend_from_slice(&chunk);
    }
    let payload:Value=serde_json::from_slice(&data).map_err(s::io)?;
    if !payload["config"].is_object(){return Err(Error::bad("Invalid primary payload"));}
    if hash(&shared(&payload["config"]))!=strval(&payload,"sha256"){return Err(Error::bad("Primary configuration hash mismatch"));}
    Ok(payload)
}
pub fn merge(local:&Value,payload:&Value)->Result<Value>{
    let mut merged=local.clone();let remote=shared(&payload["config"]);
    for(k,v)in remote.as_object().unwrap(){merged[k.as_str()]=v.clone();}
    if remote.get("networks").is_none(){s::remove_key(&mut merged,"networks");s::remove_key(&mut merged,"interfaces");}
    // Retain backup-specific listening interface mappings for matching subnets.
    if let Some(nets)=merged["networks"].as_array_mut(){
        for n in nets{
            if let Some(prior)=array(&local["networks"]).iter().find(|v|v["subnet"]==n["subnet"]){n["interface"]=prior["interface"].clone();}
        }
    }
    let result=normalize(&merged)?;
    if !backup(&result)||result["ha_peer_ip"]!=local["ha_peer_ip"]||result["sync_interval"]!=local["sync_interval"]{return Err(Error::bad("Backup HA settings changed unexpectedly"));}
    Ok(result)
}
pub async fn page(root:&Value,sync:&Value)->Result<Value>{
    let items=m::interfaces().await?;
    let c=root["pending"].get("kea_dhcp").or(root.get("kea_dhcp")).cloned().unwrap_or_else(||default_config(&items));
    let u=unit().await;let state=if let Some(u)=&u{s::unit_state(u).await}else{(false,false)};
    let mut lease_root=root.clone();lease_root["kea_dhcp"]=c.clone();
    let mut leases=m::leases(&lease_root);
    for row in &mut leases{let mac=m::mac(strval(row,"mac")).unwrap_or_default();row["alias_hostname"]=json!(m::alias(root,&mac));}
    let local=if c["ha_enabled"].as_bool()==Some(true){local_ip(&c,root).await.ok()}else{None};
    let interfaces:Vec<_>=items.into_iter().filter(|v|strval(v,"name")!="lo").map(|v|json!({"name":v["name"],"type":v["type"],"addresses":v["addresses"]})).collect();
    Ok(json!({"config":c,"service":u,"active":state.0,"service_enabled":state.1,"installed":u.is_some(),"config_path":PATH,"leases":leases,
        "lease_aliases":root.get("dhcp_lease_aliases").cloned().unwrap_or(json!({})),"interfaces":interfaces,"ha_local_ip":local,
        "sync_configured":backup(&c),"read_only":backup(&root["kea_dhcp"]),"sync_status":sync,"pending":root["pending"].get("kea_dhcp").is_some()&&c!=root["kea_dhcp"]}))
}
#[cfg(test)]mod tests{
 use super::*;
 fn sample()->Value{json!({"enabled":true,"interface":"lan0","subnet":"172.16.2.0/24","pool_start":"172.16.2.100","pool_end":"172.16.2.200","router":"172.16.2.254","ha_enabled":true,"ha_role":"backup","ha_peer_ip":"172.16.2.253","sync_interval":60})}
 #[test]fn ports_and_gateway(){let c=normalize(&sample()).unwrap();let doc=render(&c,Some(("172.16.2.252","lease.so","ha.so"))).unwrap();assert_eq!(doc["Dhcp4"]["control-socket"]["socket-port"],8001);assert_eq!(doc["Dhcp4"]["hooks-libraries"][1]["parameters"]["high-availability"][0]["peers"][0]["url"],"http://172.16.2.253:8000/");}
 #[test]fn invalid_peer_ca_is_rejected(){assert!(sync_client(b"").is_err());assert!(sync_client(b"not a certificate").is_err());}
 #[test]fn overlap_invalid(){let mut c=sample();c["networks"]=json!([sample(),sample()]);assert!(normalize(&c).is_err());}
 #[test]fn sync_preserves_role(){let c=normalize(&sample()).unwrap();let mut p=c.clone();p["ha_role"]=json!("primary");p["pool_end"]=json!("172.16.2.199");let merged=merge(&c,&json!({"config":shared(&p)})).unwrap();assert!(backup(&merged));assert_eq!(merged["pool_end"],"172.16.2.199");}
}
