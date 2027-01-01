//! Networkd file editing, address modes, bridge/VLAN membership, and routes.
use crate::{Error,Result,monitor::{self as m,strval,array},store::{self as s,Files,Txn,PREFIX,NETWORKD}};
use ipnet::{IpNet,Ipv4Net};
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},net::Ipv4Addr,path::Path};
const MARK:&str="# Router Manager: no IP address";
const START:&str="# BEGIN ROUTER-MANAGER STATIC ROUTES";
const END:&str="# END ROUTER-MANAGER STATIC ROUTES";
const NO_IP:[&str;4]=["DHCP=no","LinkLocalAddressing=no","IPv6AcceptRA=no","KeepConfiguration=no"];
type Sections=Vec<(String,Vec<String>)>;
fn sections(text:&str)->Sections{
    let mut out=vec![(String::new(),Vec::new())];
    for line in text.lines(){
        let t=line.trim();
        if t.starts_with('[')&&t.ends_with(']'){out.push((t.to_owned(),Vec::new()));}
        else{out.last_mut().unwrap().1.push(line.to_owned());}
    }out
}
fn setting(line:&str)->(&str,&str){
    let line=line.trim();
    if line.starts_with('#')||line.starts_with(';'){return ("","");}
    line.split_once('=').map(|(k,v)|(k.trim(),v.trim())).unwrap_or(("",""))
}
fn serialize(sec:Sections)->String{
    let mut out=Vec::new();
    for (header,body) in sec{
        if !header.is_empty(){if out.last().is_some_and(|l:&String|!l.trim().is_empty()){out.push(String::new());}out.push(header);}
        out.extend(body);
    }format!("{}\n",out.join("\n").trim_end())
}
fn values(content:&str,header:&str,key:&str)->Vec<String>{
    let mut result=Vec::new();
    for (h,lines) in sections(content) {
        if h.eq_ignore_ascii_case(header) {
            for line in lines {
                let (k,v)=setting(&line);
                if k.eq_ignore_ascii_case(key) { result.push(v.to_owned()); }
            }
        }
    }
    result
}
fn first(content:&str,header:&str,key:&str)->Option<String>{values(content,header,key).into_iter().next()}
fn set_directive(content:&str,header:&str,key:&str,value:Option<&str>,append:bool)->String{
    let mut sec=sections(content);
    if !sec.iter().any(|(h,_)|h.eq_ignore_ascii_case(header)){sec.push((header.to_owned(),Vec::new()));}
    if !append{for(h,lines)in &mut sec{if h.eq_ignore_ascii_case(header){lines.retain(|l|!setting(l).0.eq_ignore_ascii_case(key));}}}
    if let Some(v)=value{
        let lines=&mut sec.iter_mut().find(|(h,_)|h.eq_ignore_ascii_case(header)).unwrap().1;
        if !lines.iter().any(|l|{let(k,val)=setting(l);k.eq_ignore_ascii_case(key)&&val==v}){lines.push(format!("{key}={v}"));}
    }
    serialize(sec)
}
fn remove_value(content:&str,key:&str,value:&str)->String{
    let mut sec=sections(content);
    for(h,lines)in &mut sec{if h.eq_ignore_ascii_case("[Network]"){lines.retain(|l|{let(k,v)=setting(l);!(k.eq_ignore_ascii_case(key)&&v==value)});}}
    serialize(sec)
}
fn blank(name:&str)->String{format!("[Match]\nName={name}\n\n[Network]\n")}
fn exact(c:&str,n:&str)->bool{values(c,"[Match]","Name").iter().any(|v|v==n)}
fn matches(c:&str,n:&str)->bool{
    let names=values(c,"[Match]","Name");
    names.iter().flat_map(|v|v.split_whitespace()).any(|p|glob::Pattern::new(p).is_ok_and(|p|p.matches(n)))
}
fn netdev(n:&str)->String{format!("{PREFIX}{n}.netdev")}
fn netfile(n:&str)->String{format!("{PREFIX}{n}.network")}
fn interface_file(n:&str)->String{format!("{PREFIX}interface-{n}.network")}
fn effective(staged:&Files,live:&Files,n:&str)->Option<(String,String)>{
    let mut all:Files=live.iter().filter(|(name,_)|!s::file_name(name)).map(|(k,v)|(k.clone(),v.clone())).collect();
    all.extend(staged.clone());
    all.into_iter().find(|(k,c)|k.ends_with(".network")&&exact(c,n))
}
fn target(staged:&Files,live:&Files,n:&str,fallback:String)->Result<(String,String)>{
    let (name,content)=effective(staged,live,n).map(|(k,c)|(if s::file_name(&k){k}else{fallback.clone()},c))
       .unwrap_or_else(||(fallback,blank(n)));
    // Don't pretend an earlier operator-owned file or a wildcard is overridden.
    for (k,c) in live {
        if !s::file_name(k)&&k.ends_with(".network")&&k<&name&&matches(c,n){
            return Err(Error::new(axum::http::StatusCode::CONFLICT,format!("{k} takes priority over managed configuration for {n}")));
        }
    }Ok((name,content))
}
pub fn address_state(content:Option<&str>,current:&Value)->Value{
    let mut addrs=Vec::new();
    let mode;
    if let Some(c)=content{
        let dhcp=values(c,"[Network]","DHCP").last().cloned().unwrap_or_default().to_ascii_lowercase();
        for (h,ls) in sections(c){
            if !h.eq_ignore_ascii_case("[Network]")&&!h.eq_ignore_ascii_case("[Address]"){continue;}
            for l in ls{
                let(k,v)=setting(&l);
                if k.eq_ignore_ascii_case("Address"){
                    if v.is_empty()&&h.eq_ignore_ascii_case("[Network]"){addrs.clear();}
                    else if let Ok(a)=v.parse::<IpNet>(){let a=a.to_string();if !addrs.contains(&a){addrs.push(a);}}
                }
            }
        }
        mode=if matches!(dhcp.as_str(),"ipv4"|"yes"|"true"|"on"|"1"|"both"){"dhcp"}else if !addrs.is_empty()||dhcp=="ipv6"{"static"}else{"none"};
    }else{
        addrs=array(&current["addresses"]).iter().filter_map(Value::as_str).filter(|a|!a.contains(':')).map(str::to_owned).collect();
        mode=if !array(&current["dynamic_ipv4_addresses"]).is_empty(){"dhcp"}else if addrs.is_empty(){"none"}else{"static"};
        if mode=="dhcp"{addrs.clear();}
    }
    let primary=if mode=="static"{addrs.iter().position(|a|!a.contains(':')).map(|i|addrs.remove(i))}else{None};
    json!({"address_mode":mode,"primary":primary,"additional_addresses":addrs})
}
fn address_config(name:&str,content:&str,current:&Value,update:&Value)->Result<String>{
    let saved=address_state(Some(content),current);
    let mode=update["address_mode"].as_str().unwrap_or_else(||if update["address"].is_string(){"static"}else{strval(&saved,"address_mode")});
    if name=="lo"&&mode=="none"{return Err(Error::bad("Loopback must retain its address"));}
    if !matches!(mode,"none"|"dhcp"|"static"){return Err(Error::bad("Invalid IP address mode"));}
    let mut desired=Vec::new();
    if mode=="static"{
        let a=update["address"].as_str().or(saved["primary"].as_str()).ok_or_else(||Error::bad("Static IPv4 address/CIDR required"))?;
        let addr=a.parse::<Ipv4Net>().map_err(|_|Error::bad("Invalid static IPv4 CIDR"))?;
        desired.push(addr.to_string());
    }
    if mode!="none"{
        let extra=if update["additional_addresses"].is_null(){&saved["additional_addresses"]}else{&update["additional_addresses"]};
        let a=extra.as_array().ok_or_else(||Error::bad("Additional addresses must be a list"))?;
        if a.len()>32{return Err(Error::bad("Too many additional addresses"));}
        for v in a{let ip=v.as_str().ok_or_else(||Error::bad("Invalid additional address"))?.parse::<IpNet>().map_err(|_|Error::bad("Invalid additional CIDR"))?.to_string();
            if desired.contains(&ip){return Err(Error::bad("Duplicate IP address"));}desired.push(ip);}
    }
    let mut sec=sections(content);
    let old_dhcp=values(content,"[Network]","DHCP").last().cloned().unwrap_or_default().to_ascii_lowercase();
    let keep6=matches!(old_dhcp.as_str(),"yes"|"ipv6"|"true"|"on"|"1"|"both");
    let was_none=content.contains(MARK);
    let mut blocks=BTreeMap::new();
    sec.retain(|(header,ls)|{
        if header.eq_ignore_ascii_case("[Address]"){
            if let Some(a)=ls.iter().find_map(|l|{let(k,v)=setting(l);if k.eq_ignore_ascii_case("Address"){v.parse::<IpNet>().ok().map(|i|i.to_string())}else{None}}){
                if desired.contains(&a){blocks.insert(a,(header.clone(),ls.clone()));}
            }false
        }else{true}
    });
    for (h,ls) in &mut sec{
        if !h.eq_ignore_ascii_case("[Network]"){continue;}
        ls.retain(|l|{
            let key=setting(l).0.to_ascii_lowercase();
            !(key=="address"||key=="dhcp"||l.trim()==MARK||((mode=="none"||was_none)&&matches!(key.as_str(),"linklocaladdressing"|"ipv6acceptra"|"keepconfiguration"))
              ||(mode=="none"&&matches!(key.as_str(),"gateway"|"dns"|"domains"|"defaultrouteondevice")))
        });
    }
    if !sec.iter().any(|(h,_)|h.eq_ignore_ascii_case("[Network]")){sec.push(("[Network]".into(),Vec::new()));}
    let mut lines=if mode=="none"{std::iter::once(MARK).chain(NO_IP).map(str::to_owned).collect::<Vec<_>>()}
       else{vec![format!("DHCP={}",match(mode,keep6){("dhcp",true)=>"yes",("dhcp",false)=>"ipv4",(_,true)=>"ipv6",_=>"no"})]};
    let mut extra_sections=Vec::new();
    if !blocks.is_empty(){for a in desired{extra_sections.push(blocks.remove(&a).unwrap_or_else(||("[Address]".into(),vec![format!("Address={a}")])));}}
    else{lines.extend(desired.into_iter().map(|a|format!("Address={a}")));}
    let network=&mut sec.iter_mut().find(|(h,_)|h.eq_ignore_ascii_case("[Network]")).unwrap().1;
    lines.append(network);*network=lines;sec.extend(extra_sections);
    let mut out=serialize(sec);
    if let Some(v)=update.get("mtu").filter(|v|!v.is_null()){
        let n=v.as_u64().filter(|n|(576..=65535).contains(n)).ok_or_else(||Error::bad("MTU must be 576–65535"))?;
        out=set_directive(&out,"[Link]","MTUBytes",Some(&n.to_string()),false);
    }
    if let Some(state)=update["state"].as_str().filter(|v|!v.is_empty()){
        if !matches!(state,"up"|"down"){return Err(Error::bad("Invalid link state"));}
        out=set_directive(&out,"[Link]","ActivationPolicy",Some(state),false);
    }Ok(out)
}
fn member_set(v:&Value)->Result<BTreeSet<String>>{
    let mut out=BTreeSet::new();
    let members=v.as_array().ok_or_else(||Error::bad("Members must be a list"))?;
    if members.len()>64{return Err(Error::bad("Too many bridge members"));}
    for n in members{let n=n.as_str().ok_or_else(||Error::bad("Invalid member name"))?;s::check_name(n)?;out.insert(n.to_owned());}Ok(out)
}
fn edit_members(files:&mut Files,live:&Files,items:&[Value],name:&str,current:&Value,members:&Value)->Result<()>{
    let wanted=member_set(members)?;
    if wanted.contains(name)||wanted.contains("lo"){return Err(Error::bad("Invalid bridge member"));}
    // Existing members configured by another owner cannot be silently detached.
    for member in array(&current["members"]).iter().filter_map(Value::as_str){
        if !wanted.contains(member)&&!files.values().any(|c|exact(c,member)&&values(c,"[Network]","Bridge").iter().any(|v|v==name)){
            return Err(Error::new(axum::http::StatusCode::CONFLICT,"Cannot detach externally managed bridge member"));
        }
    }
    for (k,c) in files.clone(){
        if !k.ends_with(".network"){continue;}
        if values(&c,"[Network]","Bridge").iter().any(|v|v==name){
            if let Some(member)=first(&c,"[Match]","Name"){
                if !wanted.contains(&member){
                    if k.starts_with(&format!("{PREFIX}{name}-member-")){files.remove(&k);}
                    else{files.insert(k,remove_value(&c,"Bridge",name));}
                }
            }
        }
    }
    for member in wanted{
        if !items.iter().any(|i|strval(i,"name")==member)||items.iter().any(|i|strval(i,"name")==member&&strval(i,"category")=="bridges"){
            return Err(Error::bad(format!("Invalid bridge member {member}")));
        }
        if array(&current["members"]).iter().any(|m|m.as_str()==Some(member.as_str()))||files.values().any(|c|exact(c,&member)&&values(c,"[Network]","Bridge").iter().any(|v|v==name)){continue;}
        let(k,c)=target(files,live,&member,format!("{PREFIX}{name}-member-{member}.network"))?;
        if values(&c,"[Network]","Bridge").iter().any(|v|!v.is_empty()&&v!=name){return Err(Error::bad("Member already assigned to another bridge"));}
        let c=address_config(&member,&c,&Value::Null,&json!({"address_mode":"none"}))?;
        files.insert(k,set_directive(&c,"[Network]","Bridge",Some(name),false));
    }Ok(())
}
pub async fn address_api(root:&Value,kind:&str,name:&str,detail:bool)->Result<Value>{
    s::check_name(name)?;
    let live=s::snapshot()?;let staged=s::files(&s::draft(root)["files"])?;
    let items=m::interfaces().await?;
    let current=items.iter().find(|i|strval(i,"name")==name&&(kind=="interfaces"||strval(i,"category")==kind)).ok_or_else(||Error::new(axum::http::StatusCode::NOT_FOUND,"Interface not found"))?;
    let source=effective(&staged,&live,name);
    let state=address_state(source.as_ref().map(|(_,c)|c.as_str()),current);
    if detail{let mut item=current.clone();for(k,v)in state.as_object().unwrap(){item[k]=v.clone();}Ok(item)}else{Ok(state)}
}
pub async fn stage(root:&mut Value,kind:&str,method:&str,name:Option<&str>,body:&Value)->Result<Value>{
    let mut draft=s::draft(root);let mut files=s::files(&draft["files"])?;let live=s::snapshot()?;
    let items=m::interfaces().await?;let name=name.unwrap_or_else(||strval(body,"name"));s::check_name(name)?;
    if name=="lo"{return Err(Error::bad("Loopback is protected"));}
    let found=items.iter().find(|i|strval(i,"name")==name);
    if method=="POST"{
        if found.is_some()||files.contains_key(&netdev(name)){return Err(Error::bad("Interface already exists"));}
        match kind{
            "interfaces"=>{
                if !matches!(body["kind"].as_str().unwrap_or("dummy"),"dummy"|"dummy6"){return Err(Error::bad("Supported interface type: dummy"));}
                files.insert(netdev(name),format!("[NetDev]\nName={name}\nKind=dummy\n"));
                if body["mtu"].is_number(){files.insert(interface_file(name),address_config(name,&blank(name),&Value::Null,&json!({"address_mode":"none","mtu":body["mtu"]}))?);}
            },
            "bridges"=>{
                files.insert(netdev(name),format!("[NetDev]\nName={name}\nKind=bridge\n\n[Bridge]\nSTP={}\n",if body["stp"].as_bool().unwrap_or(false){"yes"}else{"no"}));
                files.insert(netfile(name),address_config(name,&blank(name),&Value::Null,body)?);
                edit_members(&mut files,&live,&items,name,&Value::Null,&body["members"])?;
            },
            "vlans"=>{
                let parent=strval(body,"parent");s::check_name(parent)?;
                if parent==name||!items.iter().any(|i|strval(i,"name")==parent){return Err(Error::bad("Invalid VLAN parent"));}
                let id=body["vlan_id"].as_u64().filter(|n|(1..=4094).contains(n)).ok_or_else(||Error::bad("VLAN ID must be 1–4094"))?;
                files.insert(netdev(name),format!("[NetDev]\nName={name}\nKind=vlan\n\n[VLAN]\nId={id}\n"));
                files.insert(netfile(name),address_config(name,&blank(name),&Value::Null,body)?);
                let(k,c)=target(&files,&live,parent,format!("{PREFIX}parent-{parent}.network"))?;
                files.insert(k,set_directive(&c,"[Network]","VLAN",Some(name),true));
            },
            _=>return Err(Error::bad("Invalid device type"))
        }
    }else if method=="PUT"{
        let current=found.ok_or_else(||Error::new(axum::http::StatusCode::NOT_FOUND,"Interface not found"))?;
        if kind!="interfaces"&&strval(current,"category")!=kind{return Err(Error::bad("Incorrect device type"));}
        if kind=="interfaces"&&strval(current,"category")=="wireless"{return Err(Error::bad("Edit wireless on Wireless page"));}
        let(k,mut c)=target(&files,&live,name,if kind=="interfaces"{interface_file(name)}else{netfile(name)})?;
        if effective(&files,&live,name).is_none(){
            let p=Path::new("/sys/class/net").join(name).join("master");
            if let Ok(master)=std::fs::read_link(p){if let Some(n)=master.file_name().and_then(|s|s.to_str()){
                if Path::new("/sys/class/net").join(n).join("bridge").is_dir(){c=set_directive(&c,"[Network]","Bridge",Some(n),false);}
                else if Path::new("/sys/class/net").join(n).join("bonding").is_dir(){c=set_directive(&c,"[Network]","Bond",Some(n),false);}
            }}
        }
        files.insert(k,address_config(name,&c,current,body)?);
        if kind=="bridges"{
            let cur=m::bridges(vec![current.clone()]).into_iter().next().unwrap_or_else(||current.clone());
            if let Some(stp)=body["stp"].as_bool(){
                if let Some(c)=files.get(&netdev(name)).cloned(){files.insert(netdev(name),set_directive(&c,"[Bridge]","STP",Some(if stp{"yes"}else{"no"}),false));}
                else if cur["stp_enabled"].as_bool()!=Some(stp){return Err(Error::bad("STP belongs to external bridge owner"));}
            }
            if !body["members"].is_null(){edit_members(&mut files,&live,&items,name,&cur,&body["members"])?;}
        }
    }else if method=="DELETE"{
        // Only delete manager-created devices, never an externally provisioned device.
        if kind=="interfaces"&&matches!(name,"lan0"|"wan0"){return Err(Error::bad("Protected interface"));}
        let key=netdev(name);
        let net=files.get(&key).ok_or_else(||Error::new(axum::http::StatusCode::CONFLICT,"Device is externally provisioned"))?;
        let k=first(net,"[NetDev]","Kind").unwrap_or_default();
        if !matches!(k.as_str(),"bridge"|"vlan"|"dummy")||(kind=="bridges"&&k!="bridge")||(kind=="vlans"&&k!="vlan"){return Err(Error::bad("Invalid device type"));}
        files.remove(&key);
        for (f,c) in files.clone(){
            if !f.ends_with(".network"){continue;}
            if exact(&c,name){files.remove(&f);continue;}
            if values(&c,"[Network]","VLAN").iter().any(|v|v==name){files.insert(f.clone(),remove_value(&c,"VLAN",name));}
            if values(&c,"[Network]","Bridge").iter().any(|v|v==name){
                if f.starts_with(&format!("{PREFIX}{name}-member-")){files.remove(&f);}
                else{files.insert(f,remove_value(&c,"Bridge",name));}
            }
        }
    }else{return Err(Error::bad("Unsupported method"));}
    draft["files"]=json!(files);s::put_draft(root,draft)?;
    Ok(json!({"name":name,"staged":true,"message":"Change staged; press Apply Changes"}))
}

pub fn route(raw:&Value)->Result<Value>{
    let dest=raw["destination"].as_str().or(raw["dst"].as_str()).unwrap_or("default");
    let dst=if dest=="default"{"default".to_owned()}else{dest.parse::<Ipv4Net>().map_err(|_|Error::bad("Invalid IPv4 route"))?.trunc().to_string()};
    let gateway=if let Some(g)=raw["gateway"].as_str().filter(|v|!v.is_empty()){Some(g.parse::<Ipv4Addr>().map_err(|_|Error::bad("Invalid gateway"))?.to_string())}else{None};
    let dev=strval(raw,"dev");s::check_name(dev)?;
    let metric=if raw["metric"].is_null(){100}else{raw["metric"].as_u64().filter(|n|*n<=u32::MAX as u64).ok_or_else(||Error::bad("Invalid route metric"))?};
    Ok(json!({"dst":dst,"gateway":gateway,"dev":dev,"metric":metric}))
}
pub async fn stage_route(root:&mut Value,method:&str,raw:&Value)->Result<Value>{
    let item=route(raw)?;
    let mut draft=s::draft(root);
    if draft["route_config"].is_null(){
        let live=m::cmd_json("ip",&["-j","route","show","proto","static"]).await?;
        let routes:Vec<_>=array(&live).iter().filter_map(|r|{let mut x=r.clone();if x["metric"].is_null(){x["metric"]=json!(0);}route(&x).ok()}).collect();
        draft["route_config"]=json!({"original":routes,"desired":routes});
    }
    let desired=draft["route_config"]["desired"].as_array_mut().ok_or_else(||Error::bad("Invalid draft routes"))?;
    desired.retain(|v|v!=&item);
    if method=="POST"{desired.push(item.clone());}
    s::put_draft(root,draft)?;Ok(json!({"message":"Route staged; live routing table unchanged","route":item}))
}
fn strip_routes(c:&str)->String{
    let mut inside=false;let mut lines=Vec::new();
    for l in c.lines(){if l.trim()==START{inside=true;continue;}if l.trim()==END{inside=false;continue;}if !inside{lines.push(l);}}
    format!("{}\n",lines.join("\n").trim_end())
}
pub fn import_routes(all:&Files)->Vec<Value>{
    let mut out=Vec::new();
    for (f,c) in all{
        if !f.ends_with(".network")||!c.contains(START){continue;}
        let Some(dev)=first(c,"[Match]","Name").filter(|n|m::valid_name(n))else{continue;};
        if let Some((_,rest))=c.split_once(START){if let Some((block,_))=rest.split_once(END){
            for (h,ls) in sections(block){
                if h!="[Route]"{continue;}let kv:BTreeMap<_,_>=ls.iter().map(|l|setting(l)).collect();
                let mut dst=kv.get("Destination").copied().unwrap_or("default");if dst=="0.0.0.0/0"{dst="default";}
                if let Ok(r)=route(&json!({"dst":dst,"dev":dev,"gateway":kv.get("Gateway"),"metric":kv.get("Metric").and_then(|v|v.parse::<u32>().ok()).unwrap_or(0)})){if !out.contains(&r){out.push(r);}}
            }
        }}
    }out
}
pub fn plan(live:&Files,desired:&Files,routes:&[Value])->Result<Files>{
    let mut all:Files=live.iter().filter(|(n,_)|!s::file_name(n)).map(|(n,c)|(n.clone(),c.clone())).collect();
    all.extend(desired.clone());
    for (name,c) in all.clone(){if name.ends_with(".network")&&c.contains(START){
        let cleaned=strip_routes(&c);
        if name.starts_with(&format!("{PREFIX}routes-"))&&first(&cleaned,"[Match]","Name").is_some_and(|n|cleaned.trim()==blank(&n).trim()){
            all.remove(&name);
        }else{all.insert(name,cleaned);}
    }}
    let mut groups=BTreeMap::<String,Vec<Value>>::new();
    for r in routes{let r=route(r)?;groups.entry(strval(&r,"dev").to_owned()).or_default().push(r);}
    for(dev,rs)in groups{
        // Do not write route blocks into shared wildcard definitions: they would
        // apply to every matching link. Require the owner to create an exact match.
        let matched=all.iter().find(|(n,c)|n.ends_with(".network")&&matches(c,&dev));
        if let Some((n,c))=matched{if !exact(c,&dev){return Err(Error::bad(format!("Route on {dev} matches shared networkd file {n}; create an exact device config first")));}}
        let target=matched.map(|(n,_)|n.clone()).unwrap_or_else(||format!("{PREFIX}routes-{dev}.network"));
        let c=all.get(&target).cloned().unwrap_or_else(||blank(&dev));
        let mut block=format!("{}\n\n{START}\n",c.trim_end());
        for r in rs{
            let dst=if strval(&r,"dst")=="default"{"0.0.0.0/0"}else{strval(&r,"dst")};
            block.push_str(&format!("[Route]\nDestination={dst}\n"));
            if let Some(g)=r["gateway"].as_str(){block.push_str(&format!("Gateway={g}\n"));}
            if let Some(metric)=r["metric"].as_u64(){if metric>0{block.push_str(&format!("Metric={metric}\n"));}}
        }
        block.push_str(&format!("{END}\n"));all.insert(target,block);
    }Ok(all)
}
pub fn install_files(tx:&mut Txn,live:&Files,desired:&Files)->Result<BTreeSet<String>>{
    let mut affected=BTreeSet::new();
    for (name,c) in live{
        if !desired.contains_key(name)&&s::file_name(name){tx.delete(&Path::new(NETWORKD).join(name))?;
            if let Some(n)=first(c,"[Match]","Name").or_else(||first(c,"[NetDev]","Name")){if m::valid_name(&n){affected.insert(n);}}
        }
    }
    for(name,c)in desired{
        if live.get(name)==Some(c){continue;}
        // External files are edited only by the route planner; snapshot names
        // originate from the local directory, never from uploaded backup paths.
        if !s::file_name(name)&&!live.contains_key(name){return Err(Error::bad("Invalid external networkd target"));}
        tx.write(&Path::new(NETWORKD).join(name),c.as_bytes(),0o644)?;
        if let Some(n)=first(c,"[Match]","Name").or_else(||first(c,"[NetDev]","Name")){if m::valid_name(&n){affected.insert(n);}}
    }Ok(affected)
}
pub async fn reload(names:&BTreeSet<String>)->Result<()>{
    s::command("networkctl",&["reload"]).await?;
    for n in names{if Path::new("/sys/class/net").join(n).exists(){s::command("networkctl",&["reconfigure",n]).await?;}}
    Ok(())
}
pub async fn remove_devices(live:&Files,desired:&Files)->Result<()>{
    for (f,c) in live{
        if !s::file_name(f)||!f.ends_with(".netdev")||desired.contains_key(f){continue;}
        if let (Some(n),Some(kind))=(first(c,"[NetDev]","Name"),first(c,"[NetDev]","Kind")){
            if !matches!(kind.as_str(),"bridge"|"vlan"|"dummy")||!m::valid_name(&n)||n=="lo"{continue;}
            let link=m::interfaces().await?.into_iter().find(|i|strval(i,"name")==n);
            if let Some(i)=link{if strval(&i,"kind")!=kind{return Err(Error::bad(format!("Refusing to delete {n}: live device type mismatch")));}
                s::command("ip",&["link","delete","dev",&n]).await?;}
        }
    }Ok(())
}
pub async fn detach_members(live:&Files,desired:&Files)->Result<()>{
    for (f,c) in live{
        if !s::file_name(f)||!f.ends_with(".network"){continue;}
        let Some(name)=first(c,"[Match]","Name")else{continue;};if !m::valid_name(&name){continue;}
        let Some(bridge)=first(c,"[Network]","Bridge")else{continue;};
        if desired.values().any(|v|exact(v,&name)&&values(v,"[Network]","Bridge").contains(&bridge)){continue;}
        let master=Path::new("/sys/class/net").join(&name).join("master");
        if std::fs::read_link(master).ok().and_then(|p|p.file_name().map(|n|n.to_string_lossy().into_owned()))==Some(bridge){
            s::command("ip",&["link","set","dev",&name,"nomaster"]).await?;
        }
    }Ok(())
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn dhcp_extra_then_clear(){let c=address_config("wan0","[Match]\nName=wan0\n[Network]\nVLAN=wan0.12\n", &Value::Null,&json!({"address_mode":"dhcp","additional_addresses":["192.168.1.1/24","2001:db8::1/64"]})).unwrap();assert!(c.contains("DHCP=ipv4")&&c.contains("Address=192.168.1.1/24"));let c=address_config("wan0",&c,&Value::Null,&json!({"address_mode":"none"})).unwrap();assert!(c.contains("VLAN=wan0.12")&&c.contains("KeepConfiguration=no")&&!c.contains("Address="));}
 #[test]fn routes_preserve_external(){let live=Files::from([("10-lan0.network".into(),blank("lan0"))]);let route=json!({"dst":"192.0.2.0/24","dev":"lan0","gateway":"172.16.2.1","metric":20});let plan=plan(&live,&Files::new(),&[route.clone()]).unwrap();assert_eq!(import_routes(&plan),vec![route]);assert!(plan["10-lan0.network"].contains("Name=lan0"));}
}
