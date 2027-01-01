//! Managed nftables tables. Never flush unrelated tables.
use crate::{Error,Result,store::{self as s,Txn},monitor::{strval,array,read_trim}};
use serde_json::{json,Value};
use std::{collections::BTreeSet,net::Ipv4Addr,path::Path};
use ipnet::Ipv4Net;
const MAIN:&str="/etc/nftables.conf";
const MANAGED:&str="/etc/nftables.d/router-manager.nft";
pub fn default_config()->Value{json!({"interfaces":[],"nat":[],"pat":[]})}
fn list<'a>(raw:&'a Value,key:&str,limit:usize)->Result<&'a [Value]>{
        if raw[key].is_null(){return Ok(&[]);}
        let a=raw[key].as_array().ok_or_else(||Error::bad("Expected firewall list"))?;
        if a.len()>limit{return Err(Error::bad("Too many firewall entries"));}Ok(a)
}
pub fn normalize(raw:&Value)->Result<Value>{
    s::object(raw)?;
    let mut interfaces=Vec::new();
    for n in list(raw,"interfaces",32)?{let n=n.as_str().ok_or_else(||Error::bad("Invalid firewall interface"))?;s::check_name(n)?;if !interfaces.contains(&n){interfaces.push(n);}}
    let mut nat=Vec::new();let mut pat=Vec::new();let mut seen=BTreeSet::new();
    for r in list(raw,"nat",100)?{
        let outbound=strval(r,"outbound");s::check_name(outbound)?;
        let t=r["source_type"].as_str().unwrap_or_else(||if !strval(r,"inbound").is_empty()&&strval(r,"source").is_empty(){"interface"}else{"cidr"});
        match t{
            "interface"=>{let inbound=strval(r,"inbound");s::check_name(inbound)?;nat.push(json!({"source_type":t,"inbound":inbound,"outbound":outbound}));},
            "cidr"=>{let source=strval(r,"source").parse::<Ipv4Net>().map_err(|_|Error::bad("Invalid source CIDR"))?.trunc();nat.push(json!({"source_type":t,"source":source.to_string(),"outbound":outbound}));},
            _=>return Err(Error::bad("Invalid NAT source type"))
        }
    }
    for r in list(raw,"pat",100)?{
        let inbound=strval(r,"inbound");s::check_name(inbound)?;
        let protocol=strval(r,"protocol");if !matches!(protocol,"tcp"|"udp"){return Err(Error::bad("Invalid protocol"));}
        let port=|k:&str|r[k].as_u64().filter(|n|(1..=65535).contains(n)).ok_or_else(||Error::bad("Invalid port"));
        let ext=port("external_port")?;let int=port("internal_port")?;
        let target=strval(r,"target").parse::<Ipv4Addr>().map_err(|_|Error::bad("Invalid port forward target"))?;
        if !seen.insert((inbound,protocol,ext)){return Err(Error::bad("Duplicate port forward"));}
        pat.push(json!({"inbound":inbound,"protocol":protocol,"external_port":ext,"internal_port":int,"target":target.to_string()}));
    }Ok(json!({"interfaces":interfaces,"nat":nat,"pat":pat}))
}
pub fn render(cfg:&Value)->String{
    let protected=array(&cfg["interfaces"]);
    let mut out=String::from("table inet router_manager_filter {\n");
    for chain in ["input","forward"]{
        out.push_str(&format!(" chain {chain} {{ type filter hook {chain} priority -5; policy {};\n",if protected.is_empty(){"accept"}else{"drop"}));
        if !protected.is_empty(){
            let names=protected.iter().map(Value::to_string).collect::<Vec<_>>().join(", ");
            if protected.len()==1{out.push_str(&format!("  iifname != {names} accept\n"));}
            else{out.push_str(&format!("  iifname != {{ {names} }} accept\n"));}
            out.push_str("  ct state established,related accept\n");
        }out.push_str(" }\n");
    }
    out.push_str("}\ntable ip router_manager_nat {\n chain prerouting { type nat hook prerouting priority dstnat; policy accept;\n");
    for r in array(&cfg["pat"]){out.push_str(&format!("  iifname {} {} dport {} dnat to {}:{}\n",r["inbound"],strval(r,"protocol"),r["external_port"],strval(r,"target"),r["internal_port"]));}
    out.push_str(" }\n chain postrouting { type nat hook postrouting priority srcnat; policy accept;\n");
    for r in array(&cfg["nat"]){if strval(r,"source_type")=="interface"{out.push_str(&format!("  iifname {} oifname {} masquerade\n",r["inbound"],r["outbound"]));}
        else{out.push_str(&format!("  ip saddr {} oifname {} masquerade\n",strval(r,"source"),r["outbound"]));}}
    out.push_str(" }\n}\n");out
}
pub struct Prepared {script:String,previous:String,main:String}
async fn existing()->Result<(String,String)>{
    // A failed list ruleset command is a real error, not evidence of no tables.
    let all=crate::monitor::cmd_json("nft",&["-j","list","tables"]).await?;
    let mut delete=String::new();let mut old=String::new();
    for (family,name) in [("inet","router_manager_filter"),("ip","router_manager_nat")]{
        if array(&all["nftables"]).iter().any(|v|v["table"]["family"].as_str()==Some(family)&&v["table"]["name"].as_str()==Some(name)){
            old.push_str(&s::command("nft",&["list","table",family,name]).await?);
            old.push('\n');delete.push_str(&format!("delete table {family} {name}\n"));
        }
    }Ok((delete,old))
}
async fn run_batch(batch:&str,check:bool)->Result<()>{
    if batch.trim().is_empty(){return Ok(());}
    let tmp=s::temp_config(Path::new("/etc/nftables.d"),batch.as_bytes(),0o600)?;
    let p=tmp.path().to_str().ok_or_else(||Error::internal("Invalid temporary file"))?;
    if check{s::command("nft",&["-c","-f",p]).await?;}else{s::command("nft",&["-f",p]).await?;}Ok(())
}
pub async fn preflight(raw:&Value)->Result<Prepared>{
    let cfg=normalize(raw)?;
    if (!array(&cfg["nat"]).is_empty()||!array(&cfg["pat"]).is_empty())&&read_trim("/proc/sys/net/ipv4/ip_forward")!="1"{
        return Err(Error::bad("IPv4 forwarding disabled; configure net.ipv4.ip_forward=1 first"));
    }
    let script=render(&cfg);
    let(delete,previous)=existing().await?;
    run_batch(&format!("{delete}{script}"),true).await?;
    let mut main=match std::fs::read_to_string(MAIN){Ok(s)=>s,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>"#!/usr/sbin/nft -f\n".into(),Err(e)=>return Err(s::io(e))};
    let included=main.lines().filter_map(|l|l.trim().strip_prefix("include ")).map(|v|v.trim().trim_matches('"').trim_matches('\''))
        .any(|v|v==MANAGED||glob::Pattern::new(v).is_ok_and(|p|p.matches(MANAGED)));
    if !included{main=format!("{}\n\ninclude \"{MANAGED}\"\n",main.trim_end());}
    Ok(Prepared{script,previous,main})
}
pub async fn install(tx:&mut Txn,p:&Prepared)->Result<()>{
    tx.write(Path::new(MANAGED),p.script.as_bytes(),0o644)?;
    tx.write(Path::new(MAIN),p.main.as_bytes(),0o644)?;
    s::command("nft",&["-c","-f",MAIN]).await?;
    let(delete,_)=existing().await?;
    let batch=format!("{delete}{}",p.script);
    run_batch(&batch,true).await?;run_batch(&batch,false).await?;
    s::command("systemctl",&["enable","nftables.service"]).await?;
    Ok(())
}
pub async fn rollback(p:&Prepared)->Result<()>{let(delete,_)=existing().await?;run_batch(&format!("{delete}{}",p.previous),false).await}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn protected(){let c=normalize(&json!({"interfaces":["wan0"],"nat":[],"pat":[]})).unwrap();let r=render(&c);assert_eq!(r.matches("policy drop").count(),2);assert!(r.contains("ct state established,related accept"));assert!(!r.contains("ct state new accept"));}
 #[test]fn injection(){assert!(normalize(&json!({"interfaces":["wan0\nflush ruleset"]})).is_err());}
}
