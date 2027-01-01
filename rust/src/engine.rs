//! All configuration endpoints. One lock serializes commits, drafts and HA pulls.
use crate::{Error,Result,auth,firewall,kea,monitor::{self as m,strval,array},network,store::{self as s,Txn},vrrp,wireless};
use axum::{http::StatusCode,response::{IntoResponse,Response},Json};
use serde_json::{json,Value};
use std::{collections::BTreeSet,path::Path,time::Duration};
use tokio::sync::Mutex;
#[derive(Default)]
pub struct Engine{
    lock:Mutex<()>,
    sync:Mutex<Value>
}
impl Engine{
    pub fn new()->Self{Self{lock:Mutex::new(()),sync:Mutex::new(json!({"last_success":null,"last_error":null,"last_hash":null}))}}
}
fn forbidden(message:&str)->Error{Error::new(StatusCode::FORBIDDEN,message)}
fn not_found()->Error{Error::new(StatusCode::NOT_FOUND,"API endpoint not found")}
fn backup_read_only(root:&Value)->Result<()>{if kea::backup(&root["kea_dhcp"]){Err(forbidden("Kea configuration is read-only on the HA backup"))}else{Ok(())}}
fn response(v:Value)->Response{Json(v).into_response()}
fn status(root:&Value)->Result<Value>{
    let rows=s::changes(root)?;
    Ok(json!({"pending":!rows.is_empty(),"count":rows.len(),"changes":rows,"storage_file":s::CONFIG,"pending_section":"pending","applied_storage_file":s::CONFIG}))
}
fn validate_wireless_map(v:&Value)->Result<Value>{
    let mut out=serde_json::Map::new();
    for(n,c)in s::object(v)?{out.insert(n.clone(),wireless::normalize(n,c)?);}Ok(Value::Object(out))
}
fn restore(root:&mut Value,raw:&Value)->Result<Value>{
    if raw["version"].as_u64()!=Some(1)||raw.get("pending").is_some(){return Err(Error::bad("Expected an applied version-1 configuration backup"));}
    if serde_json::to_vec(raw).map_err(s::io)?.len()>2_000_000{return Err(Error::bad("Backup too large"));}
    let files=s::files(&raw["files"])?;
    let routes=raw["routes"].as_array().ok_or_else(||Error::bad("Missing backup routes"))?.iter().map(network::route).collect::<Result<Vec<_>>>()?;
    let mut draft=json!({"version":1,"files":files,"route_config":{"original":root["routes"],"desired":routes}});
    if let Some(v)=raw.get("kea_dhcp"){backup_read_only(root)?;draft["kea_dhcp"]=kea::normalize(v)?;}
    else if root.get("kea_dhcp").is_some(){return Err(Error::bad("Backup has no DHCP section"));}
    if let Some(v)=raw.get("firewall"){draft["firewall"]=firewall::normalize(v)?;}
    // Old backup versions did not restore wireless/VIP or aliases. Restore
    // present sections only; leave omitted sections untouched.
    if let Some(v)=raw.get("wireless"){let mut all=root.get("wireless").cloned().unwrap_or(json!({}));let normalized=validate_wireless_map(v)?;for(k,c)in s::object(&normalized)?{all[k]=c.clone();}draft["wireless"]=all;}
    if let Some(v)=raw.get("floating_ips"){draft["floating_ips"]=vrrp::normalize(v)?;}
    if let Some(v)=raw.get("dhcp_lease_aliases"){draft["dhcp_lease_aliases"]=aliases(v)?;}
    s::put_draft(root,draft)?;
    let mut stat=status(root)?;stat["message"]=json!("Backup staged; press Apply Changes");Ok(stat)
}
fn aliases(raw:&Value)->Result<Value>{
    let mut out=serde_json::Map::new();
    for (k,v) in s::object(raw)?{
        let mac=m::mac(k).ok_or_else(||Error::bad("Invalid MAC address"))?;
        let alias=v.as_str().filter(|s|s.len()<=1024).ok_or_else(||Error::bad("Invalid alias"))?;out.insert(mac,json!(alias));
    }Ok(Value::Object(out))
}
async fn root_write(tx:&mut Txn,root:&Value)->Result<()>{
    let mut data=serde_json::to_vec_pretty(root).map_err(s::io)?;data.push(b'\n');
    tx.write(Path::new(s::CONFIG),&data,0o600)
}
async fn apply(root:&mut Value)->Result<Value>{
    let Some(pending)=root.get("pending").cloned()else{return Ok(json!({"message":"No pending network configuration changes"}))};
    let live=s::snapshot()?;let desired=s::files(&pending["files"])?;
    let routes=if let Some(r)=pending.get("route_config"){r["desired"].as_array().ok_or_else(||Error::bad("Invalid route draft"))?.iter().map(network::route).collect::<Result<Vec<_>>>()?}
        else{array(&root["routes"]).to_vec()};
    let plan=network::plan(&live,&desired,&routes)?;
    let k=if let Some(v)=pending.get("kea_dhcp"){backup_read_only(root)?;Some(kea::normalize(v)?)}else{None};
    let f=if let Some(v)=pending.get("firewall"){Some(firewall::normalize(v)?)}else{None};
    let w=if let Some(v)=pending.get("wireless"){Some(validate_wireless_map(v)?)}else{None};
    let vip=if let Some(v)=pending.get("floating_ips"){Some(vrrp::normalize(v)?)}else{None};
    let alias=if let Some(v)=pending.get("dhcp_lease_aliases"){Some(aliases(v)?)}else{None};
    // Validate generated service configurations before the first persistent
    // networkd write. Kea HA local IP is checked again after networkd reload.
    let k_pre=if let Some(c)=&k{Some(kea::preflight(c,root).await?)}else{None};
    let f_pre=if let Some(c)=&f{Some(firewall::preflight(c).await?)}else{None};
    let mut unit_before=Vec::<(String,(bool,bool))>::new();
    if let Some(p)=&k_pre{if let Some(u)=&p.unit{unit_before.push((u.clone(),s::unit_state(u).await));}}
    if let Some(w)=&w{for (n,c) in s::object(w)?{if &root["wireless"][n.as_str()]!=c{let u=wireless::unit(n);unit_before.push((u.clone(),s::unit_state(&u).await));}}}
    if vip.is_some(){unit_before.push((vrrp::UNIT.to_owned(),s::unit_state(vrrp::UNIT).await));}
    let mut tx=Txn::default();let mut affected=BTreeSet::new();
    let mut network_started=false;let mut firewall_started=false;let mut service_started=BTreeSet::new();
    let result:Result<Value>=async{
        if plan!=live{
            network_started=true;
            affected=network::install_files(&mut tx,&live,&plan)?;
            network::reload(&affected).await?;
            network::detach_members(&live,&plan).await?;
            network::remove_devices(&live,&plan).await?;
        }
        if let Some(w)=&w{
            for(n,c)in s::object(w)?{if &root["wireless"][n.as_str()]!=c{
                service_started.insert(wireless::unit(n));wireless::install(&mut tx,n,c,&root["wireless"][n.as_str()]).await?;
            }}
        }
        if let Some(v)=&vip{service_started.insert(vrrp::UNIT.to_owned());vrrp::install(&mut tx,v).await?;}
        if let Some(c)=&k{
            let mut context=root.clone();if let Some(v)=&vip{context["floating_ips"]=v.clone();}
            let prepared=kea::preflight(c,&context).await?;
            if let Some(u)=&prepared.unit{service_started.insert(u.clone());}
            kea::install(&mut tx,&prepared).await?;
        }
        if let Some(p)=&f_pre{firewall_started=true;firewall::install(&mut tx,p).await?;}
        let snapshot=s::snapshot()?;
        let mut committed=root.clone();
        committed["files"]=json!(s::managed(&snapshot));committed["systemd_networkd"]=json!(snapshot);committed["routes"]=json!(routes);
        if let Some(v)=&k{committed["kea_dhcp"]=v.clone();}
        if let Some(v)=&f{committed["firewall"]=v.clone();}
        if let Some(v)=&w{committed["wireless"]=v.clone();}
        if let Some(v)=&vip{committed["floating_ips"]=v.clone();}
        if let Some(v)=&alias{committed["dhcp_lease_aliases"]=v.clone();}
        s::remove_key(&mut committed,"pending");root_write(&mut tx,&committed).await?;
        Ok(json!({"message":"Pending configuration applied","interfaces":affected}))
    }.await;
    if let Err(e)=result{
        let mut errors=tx.rollback();
        if firewall_started{if let Some(p)=&f_pre{if let Err(e)=firewall::rollback(p).await{errors.push(e.message);}}}
        if network_started{
            if let Err(e)=s::command("systemctl",&["daemon-reload"]).await{errors.push(e.message);}
            if let Err(e)=network::reload(&affected).await{errors.push(e.message);}
            if let Err(e)=network::remove_devices(&plan,&live).await{errors.push(e.message);}
        }
        if let Some(w)=&w{
            if let Err(e)=s::command("systemctl",&["daemon-reload"]).await{errors.push(e.message);}
            let mut wireless_affected=BTreeSet::new();
            for(n,_)in s::object(w)?{if service_started.contains(&wireless::unit(n)){
                wireless::restore_mode(n,&root["wireless"][n.as_str()]).await;wireless_affected.insert(n.clone());
            }}
            if !wireless_affected.is_empty(){if let Err(e)=network::reload(&wireless_affected).await{errors.push(e.message);}}
        }
        for(u,state)in unit_before{if service_started.contains(&u){errors.extend(s::restore_unit(&u,state).await);}}
        return Err(Error::internal(format!("Apply failed: {}. Draft retained. {}",e.message,if errors.is_empty(){"Compensating rollback completed; verify live state.".to_owned()}else{format!("Rollback requires manual review: {}",errors.join("; "))})));
    }
    result
}
async fn immediate_vips(root:&mut Value,raw:&Value)->Result<Value>{
    let v=vrrp::normalize(raw)?;let state=s::unit_state(vrrp::UNIT).await;let mut tx=Txn::default();
    let result:Result<Value>=async{vrrp::install(&mut tx,&v).await?;let mut committed=root.clone();committed["floating_ips"]=v.clone();root_write(&mut tx,&committed).await?;Ok(json!({"floating_ips":vrrp::status(&v).await?}))}.await;
    if let Err(e)=result{let mut errors=tx.rollback();errors.extend(s::restore_unit(vrrp::UNIT,state).await);return Err(Error::internal(format!("VRRP apply failed: {}. Rollback: {}",e.message,if errors.is_empty(){"completed".into()}else{errors.join("; ")})));}
    result
}
async fn pull_locked(e:&Engine,root:&mut Value)->Result<Value>{
    let local=&root["kea_dhcp"];
    if !kea::backup(local){return Ok(json!({"status":"disabled"}));}
    if root["pending"].get("kea_dhcp").is_some(){return Ok(json!({"status":"skipped","reason":"Local DHCP changes are staged"}));}
    let result:Result<Value>=async{
        let payload=kea::fetch(local).await?;let merged=kea::merge(local,&payload)?;
        if kea::shared(local)==kea::shared(&merged){let mut state=e.sync.lock().await;*state=json!({"last_success":auth::now(),"last_error":null,"last_hash":payload["sha256"]});return Ok(json!({"status":"unchanged"}));}
        let prepared=kea::preflight(&merged,root).await?;let state=if let Some(u)=&prepared.unit{Some(s::unit_state(u).await)}else{None};
        let mut tx=Txn::default();
        let update:Result<()>=async{kea::install(&mut tx,&prepared).await?;let mut new=root.clone();new["kea_dhcp"]=merged;root_write(&mut tx,&new).await}.await;
        if let Err(err)=update{let mut errors=tx.rollback();if let(Some(u),Some(state))=(&prepared.unit,state){errors.extend(s::restore_unit(u,state).await);}
            return Err(Error::internal(format!("DHCP synchronization failed: {}. Rollback: {}",err.message,if errors.is_empty(){"completed".into()}else{errors.join("; ")})));}
        *e.sync.lock().await=json!({"last_success":auth::now(),"last_error":null,"last_hash":payload["sha256"]});
        Ok(json!({"status":"applied"}))
    }.await;
    if let Err(err)=&result{let mut state=e.sync.lock().await;state["last_error"]=json!(err.message);}
    result
}
pub async fn sync_loop(e:std::sync::Arc<Engine>){
    loop{
        let interval={
            let _lock=e.lock.lock().await;
            match s::read(){Ok(mut root)=>{
                let secs=root["kea_dhcp"]["sync_interval"].as_u64().filter(|n|matches!(*n,30|60|300)).unwrap_or(60);
                if kea::backup(&root["kea_dhcp"]){if let Err(err)=pull_locked(&e,&mut root).await{eprintln!("Kea sync: {}",err.message);}}secs
            },Err(err)=>{eprintln!("Kea sync: {}",err.message);60}}
        };
        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}
pub async fn startup()->Result<()>{
    let mut root=s::read()?;let snapshot=s::snapshot()?;
    // Import disk state without promoting a staged change or touching
    // externally managed networkd files. Keep any Python-era pending draft.
    root["files"]=json!(s::managed(&snapshot));root["systemd_networkd"]=json!(snapshot);
    root["routes"]=json!(network::import_routes(&snapshot));
    if root.get("pending").is_none(){
        let p=Path::new("/var/lib/router-manager/pending-config.json");
        if p.is_file(){
            let legacy:Value=serde_json::from_slice(&std::fs::read(p).map_err(s::io)?).map_err(s::io)?;
            if legacy["version"].as_u64()==Some(1)&&s::files(&legacy["files"]).is_ok(){root["pending"]=legacy;}
            else{return Err(Error::internal("Legacy pending-config.json requires manual review"));}
        }
    }
    s::write(&root)?;
    let legacy=Path::new("/var/lib/router-manager/pending-config.json");
    if legacy.is_file(){std::fs::rename(legacy,legacy.with_extension("json.migrated")).map_err(s::io)?;}
    // Reconcile only committed Kea/firewall, as the original startup did.
    if let Some(c)=root.get("kea_dhcp"){
        match kea::preflight(c,&root).await{
            Ok(p)=>{let mut tx=Txn::default();let state=if let Some(u)=&p.unit{Some(s::unit_state(u).await)}else{None};
                if let Err(e)=kea::install(&mut tx,&p).await{eprintln!("Kea startup: {}",e.message);for e in tx.rollback(){eprintln!("{e}");}
                    if let(Some(u),Some(state))=(&p.unit,state){for e in s::restore_unit(u,state).await{eprintln!("{e}");}}
                }},
            Err(e)=>eprintln!("Kea startup: {}",e.message)
        }
    }
    if let Some(c)=root.get("firewall"){
        match firewall::preflight(c).await{
            Ok(p)=>{let mut tx=Txn::default();if let Err(e)=firewall::install(&mut tx,&p).await{eprintln!("Firewall startup: {}",e.message);for e in tx.rollback(){eprintln!("{e}");}if let Err(e)=firewall::rollback(&p).await{eprintln!("Firewall rollback: {}",e.message);}}},
            Err(e)=>eprintln!("Firewall startup: {}",e.message)
        }
    }Ok(())
}
pub async fn dispatch(e:&Engine,method:&str,path:&str,body:Value,authorization:&str)->Result<Response>{
    let _lock=e.lock.lock().await;
    let mut root=s::read()?;
    match(method,path){
        ("GET","/api/config/status")=>return Ok(response(status(&root)?)),
        ("GET","/api/config/download")=>{
            s::remove_key(&mut root,"pending");
            let mut r=response(root);r.headers_mut().insert(axum::http::header::CONTENT_DISPOSITION,axum::http::HeaderValue::from_static("attachment; filename=\"config.json\""));return Ok(r);
        },
        ("POST","/api/config/discard")=>{let count=s::changes(&root)?.len();s::remove_key(&mut root,"pending");s::write(&root)?;return Ok(response(json!({"message":"Unapplied configuration discarded","discarded":count})));},
        ("POST","/api/config/restore")=>return Ok(response(restore(&mut root,&body)?)),
        ("POST","/api/config/apply")=>return Ok(response(apply(&mut root).await?)),
        ("GET","/api/routes")=>return Ok(response(m::cmd_json("ip",&["-j","route","show"]).await?)),
        ("GET","/api/routes/pending")=>return Ok(response(root["pending"].get("route_config").cloned().unwrap_or(json!({"original":[],"desired":[]})))),
        ("POST"|"DELETE","/api/routes")=>return Ok(response(network::stage_route(&mut root,method,&body).await?)),
        ("GET","/api/firewall/config")=>return Ok(response(json!({"config":root["pending"].get("firewall").or(root.get("firewall")).cloned().unwrap_or_else(firewall::default_config),"pending":root["pending"].get("firewall").is_some()}))),
        ("POST","/api/firewall/config")=>{let mut d=s::draft(&root);d["firewall"]=firewall::normalize(&body)?;s::put_draft(&mut root,d)?;return Ok(response(json!({"message":"Firewall changes staged; press Apply Changes"})));},
        ("GET","/api/firewall")=>return Ok(response(m::cmd_json("nft",&["-j","-a","list","ruleset"]).await?)),
        ("GET","/api/dhcp")=>{let state=e.sync.lock().await.clone();return Ok(response(kea::page(&root,&state).await?));},
        ("POST","/api/dhcp")=>{
            backup_read_only(&root)?;let c=kea::normalize(&body)?;let items=m::interfaces().await?;
            let names=if c["interfaces"].is_array(){array(&c["interfaces"]).iter().filter_map(Value::as_str).collect::<Vec<_>>()}else{vec![strval(&c,"interface")]};
            if names.iter().any(|n|!items.iter().any(|i|strval(i,"name")==*n)){return Err(Error::bad("DHCP interface does not exist"));}
            if c["ha_enabled"].as_bool()==Some(true){kea::local_ip(&c,&root).await?;}
            let mut d=s::draft(&root);d["kea_dhcp"]=c.clone();s::put_draft(&mut root,d)?;return Ok(response(json!({"message":"DHCP configuration staged","config":c})));
        },
        ("PUT","/api/dhcp/lease-alias")=>{
            let mac=m::mac(strval(&body,"mac")).ok_or_else(||Error::bad("Invalid MAC address"))?;
            let alias=body["alias"].as_str().filter(|s|s.len()<=1024).ok_or_else(||Error::bad("Invalid alias"))?;
            if !root["dhcp_lease_aliases"].is_object(){root["dhcp_lease_aliases"]=json!({});}
            if alias.is_empty(){s::remove_key(&mut root["dhcp_lease_aliases"],&mac);}else{root["dhcp_lease_aliases"][mac.as_str()]=json!(alias);}
            s::write(&root)?;return Ok(response(json!({"mac":mac,"alias":alias,"message":"Lease alias saved"})));
        },
        ("GET","/api/kea/config/export")=>return Ok(response(kea::export(&root,authorization)?)),
        ("POST","/api/kea/config/pull")=>return Ok(response(pull_locked(e,&mut root).await?)),
        ("GET","/api/floating-ips")=>return Ok(response(json!({"floating_ips":vrrp::status(&root.get("floating_ips").cloned().unwrap_or(json!([]))).await?}))),
        ("PUT","/api/floating-ips")=>return Ok(response(immediate_vips(&mut root,&body["floating_ips"]).await?)),
        ("POST","/api/system/reboot"|"/api/system/shutdown")=>{
            let action=if path.ends_with("reboot"){"reboot"}else{"shutdown"};
            if !Path::new("/run/systemd/system").exists(){return Err(Error::unavailable("systemd not running"));}
            tokio::spawn(async move{tokio::time::sleep(Duration::from_millis(500)).await;let _=s::command("systemctl",&["--no-block",if action=="reboot"{"reboot"}else{"poweroff"}]).await;});
            return Ok(response(json!({"status":"scheduled","action":action})));
        },
        ("POST","/api/interfaces"|"/api/bridges"|"/api/vlans")=>{
            return Ok(response(network::stage(&mut root,path.trim_start_matches("/api/"),method,None,&body).await?));
        },
        _=>()
    }
    let parts:Vec<_>=path.trim_start_matches('/').split('/').collect();
    match parts.as_slice(){
        ["api",kind @ ("interfaces"|"bridges"|"vlans"),name]=>{
            let name=percent_encoding::percent_decode_str(name).decode_utf8().map_err(|_|Error::bad("Invalid interface name"))?.into_owned();
            if method=="GET"&&*kind=="interfaces"{return Ok(response(network::address_api(&root,kind,&name,true).await?));}
            if matches!(method,"PUT"|"DELETE"){return Ok(response(network::stage(&mut root,kind,method,Some(&name),&body).await?));}
        },
        ["api",kind @ ("interfaces"|"bridges"|"vlans"),name,"addresses"] if method=="GET"=>{
            let name=percent_encoding::percent_decode_str(name).decode_utf8().map_err(|_|Error::bad("Invalid interface name"))?.into_owned();
            return Ok(response(network::address_api(&root,kind,&name,false).await?));
        },
        ["api","wireless",name,action]=>{
            let name=percent_encoding::percent_decode_str(name).decode_utf8().map_err(|_|Error::bad("Invalid interface name"))?.into_owned();
            s::check_name(&name)?;
            let items=m::interfaces().await?;
            if !items.iter().any(|i|strval(i,"name")==name&&strval(i,"category")=="wireless"){return Err(not_found());}
            if method=="GET"&&*action=="current"{return Ok(response(wireless::current(&name).await?));}
            if method=="GET"&&*action=="settings"{
                let c=&root["wireless"][name.as_str()];let p=root["pending"]["wireless"].get(name.as_str());
                return Ok(response(wireless::redacted(c,!c.is_null(),p.is_some_and(|v|v!=c))));
            }
            if method=="PUT"&&*action=="settings"{
                let mut d=s::draft(&root);
                let mut all=d.get("wireless").or(root.get("wireless")).cloned().unwrap_or(json!({}));
                let mut body=body;
                if strval(&body,"password").is_empty(){body["password"]=all[name.as_str()]["password"].clone();}
                let c=wireless::normalize(&name,&body)?;
                let bridge=strval(&c,"bridge");
                if !bridge.is_empty()&&!items.iter().any(|i|strval(i,"name")==bridge&&strval(i,"category")=="bridges"){return Err(Error::bad("Selected bridge does not exist"));}
                all[name.as_str()]=c;d["wireless"]=all;s::put_draft(&mut root,d)?;return Ok(response(json!({"staged":true})));
            }
        },
        _=>()
    }Err(not_found())
}
