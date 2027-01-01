//! Durable version-1 configuration store and compensating file transaction.
use crate::{Error,Result,monitor as m};
use serde_json::{json,Value,Map};
use std::{collections::BTreeMap,fs,io::Write,path::{Path,PathBuf},os::unix::fs::PermissionsExt,time::Duration};
use tokio::{process::Command,time::timeout};
pub const CONFIG:&str="/var/lib/router-manager/config.json";
pub const NETWORKD:&str="/etc/systemd/network";
pub const PREFIX:&str="05-router-manager-";
pub type Files=BTreeMap<String,String>;
pub fn io(e:impl std::fmt::Display)->Error{Error::internal(format!("Configuration I/O: {e}"))}
pub fn check_name(name:&str)->Result<()>{
    if !m::valid_name(name)||name.starts_with('-'){return Err(Error::bad("Invalid interface name"));}Ok(())
}
pub fn file_name(name:&str)->bool {
    name.starts_with(PREFIX) && (name.ends_with(".network")||name.ends_with(".netdev"))
        && name.len()<200 && name.bytes().all(|c|c.is_ascii_alphanumeric()||b"_.:-".contains(&c))
}
pub fn files(v:&Value)->Result<Files>{
    let map=v.as_object().ok_or_else(||Error::bad("Expected managed files object"))?;
    if map.len()>1024{return Err(Error::bad("Too many networkd files"));}
    map.iter().map(|(k,v)|{
        if !file_name(k){return Err(Error::bad(format!("Invalid managed filename: {k}")));}
        let content=v.as_str().ok_or_else(||Error::bad("Invalid networkd file content"))?;
        if content.len()>131072||content.contains('\0'){return Err(Error::bad("Invalid or oversized networkd file"));}
        Ok((k.clone(),content.to_owned()))
    }).collect()
}
pub fn snapshot_at(dir:&Path)->Result<Files>{
    let mut files=Files::new();
    let iter=match fs::read_dir(dir){Ok(i)=>i,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(files),Err(e)=>return Err(io(e))};
    for entry in iter{
        let e=entry.map_err(io)?;
        let name=e.file_name().to_string_lossy().into_owned();
        if !(name.ends_with(".network")||name.ends_with(".netdev")||name.ends_with(".link")){continue;}
        if !e.file_type().map_err(io)?.is_file(){continue;}
        files.insert(name,fs::read_to_string(e.path()).map_err(io)?);
    }Ok(files)
}
pub fn snapshot()->Result<Files>{snapshot_at(Path::new(NETWORKD))}
pub fn managed(all:&Files)->Files{all.iter().filter(|(n,_)|file_name(n)).map(|(n,c)|(n.clone(),c.clone())).collect()}
pub fn read()->Result<Value>{
    let root=match fs::read(CONFIG){
        Ok(b)=>serde_json::from_slice::<Value>(&b).map_err(io)?,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>json!({"version":1,"files":{},"routes":[]}),
        Err(e)=>return Err(io(e))
    };
    if root["version"].as_u64()!=Some(1)||!root["routes"].is_array(){return Err(Error::internal("Unsupported config.json; not modified"));}
    files(&root["files"])?;
    if let Some(p)=root.get("pending"){
        if p["version"].as_u64()!=Some(1){return Err(Error::internal("Invalid pending config version"));}
        files(&p["files"])?;
    }
    Ok(root)
}
pub fn atomic(path:&Path,bytes:&[u8],mode:u32)->Result<()>{
    let parent=path.parent().ok_or_else(||Error::internal("Invalid file path"))?;
    fs::create_dir_all(parent).map_err(io)?;
    if fs::symlink_metadata(path).is_ok_and(|m|m.file_type().is_symlink()||!m.is_file()){
        return Err(Error::internal(format!("Refusing to replace non-regular file {}",path.display())));
    }
    let mut tmp=tempfile::NamedTempFile::new_in(parent).map_err(io)?;
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode)).map_err(io)?;
    tmp.write_all(bytes).map_err(io)?;tmp.as_file().sync_all().map_err(io)?;
    tmp.persist(path).map_err(io)?;
    fs::File::open(parent).and_then(|f|f.sync_all()).map_err(io)?;
    Ok(())
}
pub fn write(root:&Value)->Result<()>{
    let mut bytes=serde_json::to_vec_pretty(root).map_err(io)?;bytes.push(b'\n');
    atomic(Path::new(CONFIG),&bytes,0o600)
}
pub fn draft(root:&Value)->Value{
    root.get("pending").cloned().unwrap_or_else(||json!({"version":1,"files":root["files"]}))
}
pub fn put_draft(root:&mut Value,d:Value)->Result<()>{root["pending"]=d;write(root)}
pub fn remove_key(v:&mut Value,k:&str){if let Some(o)=v.as_object_mut(){o.remove(k);}}
pub fn changes(root:&Value)->Result<Vec<Value>>{
    let Some(p)=root.get("pending")else{return Ok(Vec::new())};
    let live=files(&root["files"])?;let staged=files(&p["files"])?;
    let keys:std::collections::BTreeSet<_>=live.keys().chain(staged.keys()).collect();
    let mut rows=Vec::new();
    for name in keys{
        if live.get(name)==staged.get(name){continue;}
        rows.push(json!({"action":if !live.contains_key(name){"added"}else if !staged.contains_key(name){"deleted"}else{"modified"},
        "file":name,"kind":if name.ends_with(".netdev"){"Network device"}else{"Network configuration"},
        "target":name.trim_start_matches(PREFIX).trim_end_matches(".network").trim_end_matches(".netdev")}));
    }
    let specs=[("route_config","Static routes","Routing"),("kea_dhcp","Kea DHCPv4","DHCP configuration"),("wireless","Wireless","Wireless interfaces"),("firewall","nftables Firewall","Interface filtering, NAT and PAT"),("floating_ips","Floating IPs","VRRP"),("dhcp_lease_aliases","Device aliases","MAC aliases")];
    for (key,kind,target) in specs{
        if let Some(v)=p.get(key){
            let (a,b)=if key=="route_config"{(&v["original"],&v["desired"])}else{(&root[key],v)};
            if a!=b{rows.push(json!({"action":"modified","file":"config.json pending","kind":kind,"target":target}));}
        }
    }Ok(rows)
}
#[derive(Default)]
pub struct Txn {old:BTreeMap<PathBuf,Option<(Vec<u8>,u32)>>}
impl Txn{
    fn capture(&mut self,p:&Path)->Result<()>{
        if self.old.contains_key(p){return Ok(());}
        let old=match fs::symlink_metadata(p){
            Ok(m) if m.is_file()&&!m.file_type().is_symlink()=>Some((fs::read(p).map_err(io)?,m.permissions().mode()&0o777)),
            Ok(_)=>return Err(Error::internal(format!("Not a regular file: {}",p.display()))),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>None,
            Err(e)=>return Err(io(e)),
        };self.old.insert(p.to_owned(),old);Ok(())
    }
    pub fn write(&mut self,p:&Path,content:&[u8],mode:u32)->Result<()>{
        self.capture(p)?;atomic(p,content,mode)
    }
    pub fn delete(&mut self,p:&Path)->Result<()>{
        self.capture(p)?;match fs::remove_file(p){Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(io(e))}
    }
    pub fn rollback(&self)->Vec<String>{
        let mut errors=Vec::new();
        for (p,old) in &self.old{
            let r=match old{
                Some((data,mode))=>atomic(p,data,*mode),
                None=>match fs::remove_file(p){Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(io(e))}
            };if let Err(e)=r{errors.push(e.message);}
        }errors
    }
}
pub async fn command(program:&str,args:&[&str])->Result<String>{
    let mut c=Command::new(program);
    c.args(args).kill_on_drop(true).env("LC_ALL","C");
    let output=timeout(Duration::from_secs(45),c.output()).await.map_err(|_|Error::unavailable(format!("{program} timed out")))?
        .map_err(|e|Error::unavailable(format!("{program}: {e}")))?;
    if !output.status.success(){
        let details=String::from_utf8_lossy(&output.stderr);
        let stdout=String::from_utf8_lossy(&output.stdout);
        return Err(Error::internal(format!("{program} failed: {}",if details.trim().is_empty(){stdout.trim()}else{details.trim()})));
    }Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
pub async fn unit_state(unit:&str)->(bool,bool){
    let a=command("systemctl",&["is-active",unit]).await.is_ok_and(|s|s.trim()=="active");
    let e=command("systemctl",&["is-enabled",unit]).await.is_ok_and(|s|matches!(s.trim(),"enabled"|"enabled-runtime"|"static"));
    (a,e)
}
pub async fn service(unit:&str,enabled:bool)->Result<()>{
    if enabled{
        command("systemctl",&["enable",unit]).await?;
        command("systemctl",&["restart",unit]).await?;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        if !unit_state(unit).await.0{return Err(Error::internal(format!("{unit} did not stay active; inspect journalctl")));}
    }else{
        command("systemctl",&["disable","--now",unit]).await?;
    }Ok(())
}
pub async fn restore_unit(unit:&str,state:(bool,bool))->Vec<String>{
    let mut errors=Vec::new();
    for action in [if state.1{"enable"}else{"disable"},if state.0{"restart"}else{"stop"}]{
        if let Err(e)=command("systemctl",&[action,unit]).await{errors.push(e.message);}
    }errors
}
pub fn temp_config(dir:&Path,bytes:&[u8],mode:u32)->Result<tempfile::NamedTempFile>{
    fs::create_dir_all(dir).map_err(io)?;
    let mut tmp=tempfile::Builder::new().prefix("router-manager-").suffix(".test").tempfile_in(dir).map_err(io)?;
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode)).map_err(io)?;
    tmp.write_all(bytes).map_err(io)?;tmp.as_file().sync_all().map_err(io)?;Ok(tmp)
}
pub fn object(v:&Value)->Result<&Map<String,Value>>{v.as_object().ok_or_else(||Error::bad("Expected JSON object"))}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn reject_paths(){assert!(!file_name("05-router-manager-../test.network"));assert!(files(&json!({"../outside.network":"test"})).is_err());}
 #[test]fn atomic_rollback(){let d=tempfile::tempdir().unwrap();let p=d.path().join("test");atomic(&p,b"old",0o600).unwrap();let mut t=Txn::default();t.write(&p,b"new",0o644).unwrap();assert!(t.rollback().is_empty());assert_eq!(fs::read(p).unwrap(),b"old");}
}
