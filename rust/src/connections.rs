//! Native conntrack parsing and original-direction per-device filtering.
use crate::{auth, monitor::{self as m, strval, array, Networks}, Error, Result};
use serde::Deserialize;
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},net::IpAddr,time::{Duration,Instant}};
use tokio::sync::Mutex;
const LIMIT:usize=2000;
type CacheEntry=(Instant,Vec<Value>,Option<String>);
pub type Cache=Mutex<BTreeMap<String,CacheEntry>>;

#[derive(Default,Deserialize)]
pub struct Filters {
    #[serde(default)] pub interface:String,
    #[serde(default)] pub client:String,
    #[serde(default)] pub device:String,
}
pub fn parse(raw:&str)->Vec<Value> {
    let mut rows=Vec::new();
    for line in raw.lines(){
        let fields:Vec<_>=line.split_whitespace().collect();
        if fields.len()<6 || !matches!(fields[0],"ipv4"|"ipv6"){continue;}
        let timeout=fields[4].parse::<u64>().ok();
        let mut original=BTreeMap::<&str,&str>::new();let mut reply=BTreeMap::<&str,&str>::new();
        let mut flags=BTreeSet::new();let mut state="";let mut in_reply=false;
        for t in &fields[4..]{
            if let Some(f)=t.strip_prefix('[').and_then(|s|s.strip_suffix(']')) {flags.insert(f);}
            else if let Some((k,v))=t.split_once('='){
                if k=="src" && original.contains_key("src"){in_reply=true;}
                if matches!(k,"src"|"dst"|"sport"|"dport"|"bytes"|"packets"|"type"|"code"|"id"){
                    (if in_reply{&mut reply}else{&mut original}).entry(k).or_insert(v);
                }
            }else if original.is_empty()&&!t.bytes().all(|c|c.is_ascii_digit())&&
                t.bytes().any(|c|c.is_ascii_uppercase())&&!t.bytes().any(|c|c.is_ascii_lowercase()) {state=t;}
        }
        let (Some(src),Some(dst))=(original.get("src").and_then(|s|s.parse::<IpAddr>().ok()),original.get("dst").and_then(|s|s.parse::<IpAddr>().ok())) else{continue;};
        if src.is_ipv4()!=(fields[0]=="ipv4")||src.is_ipv4()!=dst.is_ipv4(){continue;}
        if state.is_empty(){state=if flags.contains("UNREPLIED"){"UNREPLIED"}else if flags.contains("ASSURED"){"ASSURED"}else{"TRACKED"};}
        rows.push(json!({"source_ip":src.to_string(),"destination_ip":dst.to_string(),"protocol":fields[2].to_ascii_uppercase(),
          "state":state,"timeout_seconds":timeout,"source_port":original.get("sport").and_then(|s|s.parse::<u16>().ok()),
          "destination_port":original.get("dport").and_then(|s|s.parse::<u16>().ok()),
          "original_bytes":original.get("bytes").and_then(|s|s.parse::<u64>().ok()),
          "reply_bytes":reply.get("bytes").and_then(|s|s.parse::<u64>().ok())}));
    }
    rows
}
fn source_interface(addr:IpAddr,nets:&Networks)->Option<&str>{
    let mut length=None;let mut best=None;
    for (name,prefixes) in nets{
        for n in prefixes{
            if !n.contains(&addr){continue;}
            let prefix=n.prefix_len();
            if length.map_or(true,|l|prefix>l){length=Some(prefix);best=Some(name.as_str());}
            else if length==Some(prefix)&&best!=Some(name.as_str()){best=None;}
        }
    }
    best
}
fn default_interface(nets:&Networks,kea:&Value)->String{
    if nets.contains_key("lan0"){return "lan0".to_owned();}
    if let Some(n)=nets.keys().find(|n|n.to_ascii_lowercase().starts_with("lan")){return n.clone();}
    let configured:Vec<&str>=if array(&kea["interfaces"]).is_empty(){vec![strval(kea,"interface")]}
        else{array(&kea["interfaces"]).iter().filter_map(Value::as_str).collect()};
    configured.into_iter().find(|n|nets.contains_key(*n)&&!n.to_ascii_lowercase().starts_with("wan")).unwrap_or("").to_owned()
}
fn normalize_device(value:&str)->Result<String>{
    if value.is_empty(){return Ok(String::new());}
    if let Some(v)=value.strip_prefix("mac:").and_then(m::mac){return Ok(format!("mac:{v}"));}
    if let Some(v)=value.strip_prefix("ip:").and_then(|s|s.parse::<IpAddr>().ok()){return Ok(format!("ip:{v}"));}
    Err(Error::bad("Invalid source device"))
}
fn identity(ip:&str,neighbor_mac:&BTreeMap<String,String>,lease_by_ip:&BTreeMap<String,&Value>,root:&Value)->Value{
    let lease=lease_by_ip.get(ip);
    let lease_mac=lease.and_then(|l|m::mac(strval(l,"mac")));
    let mac=neighbor_mac.get(ip).cloned().or_else(||lease_mac.clone()).unwrap_or_default();
    let hostname=if !mac.is_empty()&&lease_mac.as_deref()==Some(mac.as_str()){
        lease.map(|l|strval(l,"hostname")).filter(|s|*s!="—").unwrap_or("")
    }else{""};
    let device=if mac.is_empty(){format!("ip:{ip}")}else{format!("mac:{mac}")};
    json!({"mac":mac,"hostname":hostname,"alias_hostname":m::alias(root,&mac),"device_id":device})
}
fn summarize(rows:&[Value],nets:&Networks,local:&BTreeSet<IpAddr>,filter:&Filters,neighbors:&[Value],leases:&[Value],root:&Value)->Value{
    let neighbor_mac:BTreeMap<_,_>=neighbors.iter().filter(|n|strval(n,"interface")==filter.interface)
      .filter_map(|n|m::mac(strval(n,"mac")).map(|mac|(strval(n,"ip").to_owned(),mac))).collect();
    let lease_by_ip:BTreeMap<_,_>=leases.iter().map(|n|(strval(n,"address").to_owned(),n)).collect();
    let mut counts=BTreeMap::<IpAddr,u64>::new();let mut kept=Vec::new();let mut matched=0u64;
    let mut identities=BTreeMap::<IpAddr,Value>::new();
    for row in rows{
        let Ok(ip)=strval(row,"source_ip").parse::<IpAddr>()else{continue;};
        if local.contains(&ip)||ip.is_loopback()||ip.is_unspecified()||ip.is_multicast()||source_interface(ip,nets)!=Some(filter.interface.as_str()){continue;}
        *counts.entry(ip).or_default()+=1;
        let ip_s=ip.to_string();
        let info=identities.entry(ip).or_insert_with(||identity(&ip_s,&neighbor_mac,&lease_by_ip,root));
        if !filter.client.is_empty()&&filter.client!=ip_s{continue;}
        if !filter.device.is_empty()&&filter.device!=strval(info,"device_id")&&filter.device!=format!("ip:{ip_s}"){continue;}
        matched+=1;
        if kept.len()<LIMIT{kept.push((ip,row.clone()));}
    }
    let mut grouped=BTreeMap::<String,Value>::new();let mut keys=Vec::new();
    for (ip,count) in &counts{
        let info=&identities[ip];let key=strval(info,"device_id");
        if !grouped.contains_key(key){
            let mut device=info.clone();device["ip"]=json!(ip.to_string());device["ips"]=json!([]);device["connection_count"]=json!(0);
            grouped.insert(key.to_owned(),device);keys.push(key.to_owned());
        }
        let group=grouped.get_mut(key).unwrap();
        group["ips"].as_array_mut().unwrap().push(json!(ip.to_string()));
        group["connection_count"]=json!(group["connection_count"].as_u64().unwrap_or(0)+count);
        if strval(group,"hostname").is_empty(){group["hostname"]=info["hostname"].clone();}
    }
    let mut connections:Vec<_>=kept.into_iter().map(|(ip,mut row)|{
        let ident=&identities[&ip];
        for key in ["mac","alias_hostname","device_id"]{row[key]=ident[key].clone();}
        row["hostname"]=grouped[strval(ident,"device_id")]["hostname"].clone();
        row
    }).collect();
    connections.sort_by_key(|r|(strval(r,"source_ip").parse::<IpAddr>().ok(),strval(r,"destination_ip").parse::<IpAddr>().ok(),
      strval(r,"protocol").to_owned(),r["destination_port"].as_u64().unwrap_or(0)));
    let devices:Vec<_>=keys.iter().filter_map(|k|grouped.remove(k)).collect();
    json!({"devices":devices,"total_connections":counts.values().sum::<u64>(),"matching_connections":matched,
      "truncated":matched>connections.len() as u64,"connections":connections})
}
pub async fn endpoint(cache:&Cache,mut filter:Filters)->Result<Value>{
    let items=m::interfaces().await?;let (nets,local)=m::networks(&items);let root=m::read_config()?;
    let choices:Vec<_>=nets.iter().map(|(n,p)|json!({"name":n,"networks":p.iter().map(ToString::to_string).collect::<Vec<_>>()})).collect();
    if filter.interface.is_empty(){filter.interface=default_interface(&nets,&root["kea_dhcp"]);}
    if !filter.interface.is_empty()&&!nets.contains_key(&filter.interface){return Err(Error::bad("Selected interface no longer has an IP network. Select another interface."));}
    if !filter.client.is_empty(){filter.client=filter.client.parse::<IpAddr>().map_err(|_|Error::bad("Invalid client IP address"))?.to_string();}
    filter.device=normalize_device(&filter.device)?;
    let mut result=json!({"interface":filter.interface,"interfaces":choices,"client":filter.client,"device":filter.device,
      "devices":[],"connections":[],"total_connections":0,"matching_connections":0,"truncated":false,"warnings":[],"sampled_at":auth::now(),"available":false});
    if filter.interface.is_empty(){return Ok(result);}
    let families:BTreeSet<_>=nets[&filter.interface].iter().map(|n|if n.addr().is_ipv4(){"ipv4"}else{"ipv6"}).collect();
    let mut rows=Vec::new();let mut warnings=Vec::new();
    {
      let mut cache=cache.lock().await;
      for family in &families{
        let expired=cache.get(*family).map_or(true,|(time,_,_)|time.elapsed()>=Duration::from_secs(3));
        if expired{
            let (rows,error)=match m::cmd("conntrack",&["-L","-f",family,"-o","extended"]).await{
                Ok(raw)=>(parse(&raw),None),Err(e)=>(Vec::new(),Some(e.message))};
            cache.insert((*family).to_owned(),(Instant::now(),rows,error));
        }
        if let Some((_,records,error))=cache.get(*family){rows.extend(records.iter().cloned());if let Some(e)=error{warnings.push(e.clone());}}
      }
    }
    result["warnings"]=json!(warnings);
    if warnings.len()==families.len(){return Ok(result);}
    let neighbors=m::neighbors(&root).await;
    let stat=summarize(&rows,&nets,&local,&filter,&neighbors,&m::leases(&root),&root);
    for(k,v)in stat.as_object().unwrap(){result[k]=v.clone();}
    result["available"]=json!(true);result["sampled_at"]=json!(auth::now());Ok(result)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn original_tuple_not_reply_nat(){
      let rows=parse("ipv4 2 tcp 6 120 ESTABLISHED src=192.168.1.5 dst=203.0.113.7 sport=44000 dport=443 packets=3 bytes=400 src=203.0.113.7 dst=198.51.100.1 sport=443 dport=44000 packets=2 bytes=100 [ASSURED]");
      assert_eq!(rows[0]["source_ip"],"192.168.1.5");assert_eq!(rows[0]["destination_port"],443);assert_eq!(rows[0]["reply_bytes"],100);
    }
    #[test]
    fn ambiguous_prefix_not_guessed(){
      let(sets,_)=m::networks(&[json!({"name":"lan0","addresses":["192.168.1.1/24"]}),json!({"name":"lan1","addresses":["192.168.1.2/24"]})]);
      assert_eq!(source_interface("192.168.1.5".parse().unwrap(),&sets),None);
    }
    #[test]
    fn device_groups_dual_stack_filter(){
      let(sets,local)=m::networks(&[json!({"name":"lan0","addresses":["192.168.1.1/24","2001:db8::1/64"]})]);
      let rows=parse("ipv4 2 tcp 6 120 ESTABLISHED src=192.168.1.5 dst=203.0.113.7 sport=44 dport=443\nipv6 10 tcp 6 120 ESTABLISHED src=2001:db8::5 dst=2001:db9::7 sport=44 dport=443");
      let neighbors=vec![json!({"ip":"192.168.1.5","mac":"aa:bb:cc:dd:ee:01","interface":"lan0"}),json!({"ip":"2001:db8::5","mac":"aa:bb:cc:dd:ee:01","interface":"lan0"})];
      let f=Filters{interface:"lan0".into(),device:"mac:aa:bb:cc:dd:ee:01".into(),..Default::default()};
      let result=summarize(&rows,&sets,&local,&f,&neighbors,&[],&json!({}));
      assert_eq!(result["devices"].as_array().unwrap().len(),1);assert_eq!(result["matching_connections"],2);
    }
}
