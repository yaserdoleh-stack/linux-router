//! Native wireless client/AP renderer and per-interface systemd orchestration.
use crate::{Error,Result,monitor::{self as m,strval},store::{self as s,Txn,NETWORKD}};
use serde_json::{json,Value};
use ipnet::Ipv4Net;
use std::{net::{IpAddr,Ipv4Addr},path::Path,time::Duration};
pub fn unit(name:&str)->String{format!("router-manager-wireless-{name}.service")}
fn paths(name:&str)->(String,String,String){(format!("/etc/router-manager/wireless/{name}.conf"),format!("/etc/systemd/system/{}",unit(name)),format!("{NETWORKD}/04-router-manager-wireless-{name}.network"))}
pub fn normalize(name:&str,c:&Value)->Result<Value>{
    s::check_name(name)?;if name.contains(':'){return Err(Error::bad("Invalid wireless interface name"));}
    s::object(c)?;
    let enabled=c["enabled"].as_bool().unwrap_or(true);
    let mode=c["mode"].as_str().unwrap_or("client");if !matches!(mode,"client"|"access_point"){return Err(Error::bad("Choose Client or Access Point"));}
    let band=if mode=="client"{"auto"}else{c["band"].as_str().unwrap_or("2.4")};
    let allowed:&[u64]=match band{"2.4"=>&[1,2,3,4,5,6,7,8,9,10,11],"5"=>&[36,40,44,48,149,153,157,161,165],"6"=>&[5,21,37,53,69,85,101,117,133,149,165,181,197,213,229],"auto" if mode=="client"=>&[],_=>return Err(Error::bad("Invalid frequency band"))};
    let channel=if mode=="client"||c["channel"].is_null()||c["channel"].as_str().is_some_and(|s|s=="auto"||s=="0"||s.is_empty())||c["channel"].as_u64()==Some(0){json!("auto")}
        else{let n=c["channel"].as_u64().or_else(||c["channel"].as_str().and_then(|v|v.parse().ok())).filter(|n|allowed.contains(n)).ok_or_else(||Error::bad("Unsupported channel"))?;json!(n)};
    let ssid=strval(c,"ssid");let password=strval(c,"password");
    if enabled&&(ssid.is_empty()||ssid.len()>32||ssid.chars().any(|c|c.is_control())||password.len()<8||password.len()>63||!password.bytes().all(|c|(32..=126).contains(&c))){
        return Err(Error::bad("SSID must be 1–32 bytes and WPA2 password 8–63 printable ASCII characters"));
    }
    if enabled&&mode=="access_point"&&band=="6"{return Err(Error::bad("6 GHz AP requires WPA3-SAE/PMF; WPA2 AP is unsupported"));}
    let bridge=strval(c,"bridge");if !bridge.is_empty(){s::check_name(bridge)?;if bridge==name||bridge=="lo"{return Err(Error::bad("Invalid bridge"));}}
    let mode_ip=if !bridge.is_empty(){"none"}else{c["address_mode"].as_str().unwrap_or("dhcp")};
    if !matches!(mode_ip,"none"|"dhcp"|"static"){return Err(Error::bad("Invalid IP configuration mode"));}
    let (address,gateway,dns)=if mode_ip=="static"{
        let address=strval(c,"address").parse::<Ipv4Net>().map_err(|_|Error::bad("Invalid static IPv4 address"))?.to_string();
        let gateway=if strval(c,"gateway").is_empty(){String::new()}else{strval(c,"gateway").parse::<Ipv4Addr>().map_err(|_|Error::bad("Invalid gateway"))?.to_string()};
        let dns=strval(c,"dns").replace(','," ").split_whitespace().map(|v|v.parse::<IpAddr>().map(|p|p.to_string()).map_err(|_|Error::bad("Invalid DNS address"))).collect::<Result<Vec<_>>>()?.join(" ");
        (address,gateway,dns)
    }else{(String::new(),String::new(),String::new())};
    Ok(json!({"enabled":enabled,"mode":mode,"band":band,"channel":channel,"ssid":ssid,"password":password,"bridge":bridge,"address_mode":mode_ip,"address":address,"gateway":gateway,"dns":dns}))
}
pub fn redacted(c:&Value,applied:bool,pending:bool)->Value{
    let mut out=json!({"enabled":false,"band":"2.4","mode":"client","ssid":"","channel":"auto","bridge":"","address_mode":"dhcp","address":"","gateway":"","dns":""});
    for k in ["enabled","band","mode","ssid","channel","bridge","address_mode","address","gateway","dns"]{if let Some(v)=c.get(k){out[k]=v.clone();}}
    out["password_configured"]=json!(!strval(c,"password").is_empty());out["applied"]=json!(applied);out["pending_changes"]=json!(pending);out
}
fn psk(c:&Value)->String{
    let mut key=[0u8;32];pbkdf2::pbkdf2_hmac::<sha1::Sha1>(strval(c,"password").as_bytes(),strval(c,"ssid").as_bytes(),4096,&mut key);hex::encode(key)
}
pub fn config(name:&str,c:&Value)->String{
    let ssid=hex::encode(strval(c,"ssid").as_bytes());let psk=psk(c);
    if strval(c,"mode")=="client"{format!("ctrl_interface=/run/wpa_supplicant\nnetwork={{\n    ssid={ssid}\n    psk={psk}\n    key_mgmt=WPA-PSK\n}}\n")}
    else{format!("interface={name}\ndriver=nl80211\nssid2={ssid}\nhw_mode={}\nchannel={}\nwpa=2\nwpa_key_mgmt=WPA-PSK\nwpa_psk={psk}\nrsn_pairwise=CCMP\n",
        if strval(c,"band")=="2.4"{"g"}else{"a"},c["channel"].as_u64().unwrap_or(0))}
}
fn unit_file(name:&str,c:&Value)->String{
    let mode=strval(c,"mode");let (conf,_,_)=paths(name);
    let exec=if mode=="client"{format!("/usr/sbin/wpa_supplicant -i{name} -c{conf}")}else{format!("/usr/sbin/hostapd {conf}")};
    format!("[Unit]\nDescription=Router Manager wireless {mode} on {name}\nAfter=systemd-udev-settle.service\nWants=systemd-udev-settle.service\n\n[Service]\nType=simple\nExecStart={exec}\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n")
}
pub fn networkd(name:&str,c:&Value)->Option<String>{
    let enabled=c["enabled"].as_bool()==Some(true);let ip=strval(c,"address_mode");
    if !enabled&&ip!="none"{return None;}
    let mut out=format!("[Match]\nName={name}\n\n[Network]\n");
    let bridge=strval(c,"bridge");
    if enabled&&!bridge.is_empty(){out.push_str(&format!("Bridge={bridge}\n"));}
    match ip{
        "dhcp"=>out.push_str("DHCP=ipv4\n"),
        "static"=>{out.push_str(&format!("Address={}\n",strval(c,"address")));for(k,key)in [("gateway","Gateway"),("dns","DNS")]{let v=strval(c,k);if !v.is_empty(){out.push_str(&format!("{key}={v}\n"));}}},
        _=>out.push_str("DHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nKeepConfiguration=no\n")
    }Some(out)
}
pub async fn current(name:&str)->Result<Value>{
    s::check_name(name)?;let (p,_,_)=paths(name);let c=std::fs::read_to_string(&p).unwrap_or_default();let u=unit(name);
    let (active,enabled)=s::unit_state(&u).await;
    let mut out=json!({"configured":Path::new(&p).is_file(),"enabled":enabled,"mode":null,"ssid":"","band":null,"channel":null,"password_configured":false,
      "service_status":if active{"active"}else{"inactive"},"interface_mode":"unknown","frequency_mhz":null,"operating_channel":null});
    let mut ssid=String::new();
    for line in c.lines(){
        if let Some((k,v))=line.trim().split_once('='){
            match k{"interface"=>out["mode"]=json!("access_point"),"network"=>out["mode"]=json!("client"),"ssid2"|"ssid"=>{ssid=hex::decode(v).ok().and_then(|b|String::from_utf8(b).ok()).unwrap_or_else(||v.trim_matches('"').to_owned());},
             "psk"|"wpa_psk"|"wpa_passphrase"=>out["password_configured"]=json!(true),"hw_mode"=>out["band"]=json!(if v=="g"{"2.4"}else{"5"}),
             "channel"=>if let Ok(n)=v.parse::<u64>(){out["channel"]=if n==0{json!("auto")}else{json!(n)}},_=>()}
        }
    }
    if out["mode"]=="client"{out["band"]=json!("auto");out["channel"]=json!("auto");}out["ssid"]=json!(ssid);
    if let Ok(raw)=m::cmd("iw",&["dev",name,"info"]).await{for line in raw.lines(){let f:Vec<_>=line.split_whitespace().collect();
        if f.first()==Some(&"type")&&f.len()>1{out["interface_mode"]=json!(f[1]);}
        if f.first()==Some(&"channel")&&f.len()>2{out["operating_channel"]=json!(f[1].parse::<u64>().ok());out["frequency_mhz"]=json!(f[2].trim_start_matches('(').parse::<u64>().ok());}
    }}Ok(out)
}
pub async fn install(tx:&mut Txn,name:&str,c:&Value,previous:&Value)->Result<()>{
    let c=normalize(name,c)?;let (conf,unit_path,net)=paths(name);let u=unit(name);
    let enabled=c["enabled"].as_bool()==Some(true);
    if enabled{
        let binary=if strval(&c,"mode")=="client"{"/usr/sbin/wpa_supplicant"}else{"/usr/sbin/hostapd"};
        if !Path::new(binary).is_file(){return Err(Error::unavailable(format!("{binary} is not installed")));}
    }
    if Path::new(&unit_path).is_file(){s::command("systemctl",&["stop",&u]).await?;}
    if strval(&c,"mode")=="client"&&enabled{
        if strval(&c,"bridge").is_empty(){
            if Path::new("/sys/class/net").join(name).join("master").exists(){s::command("ip",&["link","set","dev",name,"nomaster"]).await?;}
            if strval(previous,"mode")=="client"&&!strval(previous,"bridge").is_empty(){s::command("iw",&["dev",name,"set","4addr","off"]).await?;}
        }else{s::command("iw",&["dev",name,"set","4addr","on"]).await.map_err(|_|Error::bad("Client bridging requires 4-address/WDS support"))?;}
    }else if strval(previous,"mode")=="client"&&!strval(previous,"bridge").is_empty(){
        let _=s::command("iw",&["dev",name,"set","4addr","off"]).await;
    }
    if enabled{tx.write(Path::new(&conf),config(name,&c).as_bytes(),0o600)?;tx.write(Path::new(&unit_path),unit_file(name,&c).as_bytes(),0o644)?;}
    if let Some(content)=networkd(name,&c){tx.write(Path::new(&net),content.as_bytes(),0o644)?;}else{tx.delete(Path::new(&net))?;}
    s::command("networkctl",&["reload"]).await?;s::command("systemctl",&["daemon-reload"]).await?;
    if enabled{
        let _=s::command("systemctl",&["reset-failed",&u]).await;
        s::service(&u,true).await.map_err(|_|Error::internal(format!("Wireless service {u} failed; inspect journalctl")))?;
        tokio::time::sleep(Duration::from_millis(800)).await;
        if !s::unit_state(&u).await.0{return Err(Error::internal(format!("{u} failed to remain active")));}
    }else if Path::new(&unit_path).is_file(){s::service(&u,false).await?;}
    s::command("networkctl",&["reconfigure",name]).await?;Ok(())
}
pub async fn restore_mode(name:&str,old:&Value){
    let mode=if strval(old,"mode")=="client"&&!strval(old,"bridge").is_empty(){"on"}else{"off"};
    let _=s::command("iw",&["dev",name,"set","4addr",mode]).await;
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn no_ip(){let c=normalize("wlan0",&json!({"mode":"client","enabled":true,"ssid":"home","password":"12345678","address_mode":"none"})).unwrap();assert!(networkd("wlan0",&c).unwrap().contains("DHCP=no"));assert!(!config("wlan0",&c).contains("12345678"));}
}
