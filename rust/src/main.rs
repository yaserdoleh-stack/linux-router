//! Native Rust Router Manager HTTPS service; no Python engine.
mod auth;
mod connections;
mod monitor;
mod store;
mod network;
mod firewall;
mod kea;
mod wireless;
mod vrrp;
mod engine;

use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode, Uri},
    response::{Html, IntoResponse, Redirect, Response},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr, TcpListener},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use axum_server::tls_rustls::RustlsConfig;

const INDEX: &str = include_str!("../../index.html");
const LOGIN: &str = include_str!("../../login.html");
const MAX_BODY: usize = 16 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error {
    status: StatusCode,
    pub message: String,
}
impl Error {
    fn new(status: StatusCode, m: impl Into<String>) -> Self { Self { status, message: m.into() } }
    pub fn bad(m: impl Into<String>) -> Self {Self::new(StatusCode::BAD_REQUEST,m)}
    pub fn internal(m: impl Into<String>) -> Self {Self::new(StatusCode::INTERNAL_SERVER_ERROR,m)}
    pub fn unavailable(m: impl Into<String>) -> Self {Self::new(StatusCode::SERVICE_UNAVAILABLE,m)}
}
impl IntoResponse for Error {
    fn into_response(self) -> Response { (self.status, Json(json!({"detail":self.message}))).into_response() }
}

#[derive(Clone)]
struct AppState(Arc<Inner>);
struct Inner {
    auth: PathBuf,
    engine: Arc<engine::Engine>,
    attempts: Mutex<HashMap<IpAddr,VecDeque<Instant>>>,
    password_jobs: Arc<Semaphore>,
    cpu: Mutex<Option<(u64,u64)>>,
    conntrack: connections::Cache,
}
impl AppState {
    fn new(auth:PathBuf)->Self {
        Self(Arc::new(Inner{auth,engine:Arc::new(engine::Engine::new()),attempts:Mutex::new(HashMap::new()),password_jobs:Arc::new(Semaphore::new(2)),cpu:Mutex::new(None),conntrack:Default::default()}))
    }
}

fn secure_headers(mut response:Response)->Response {
    let headers=response.headers_mut();
    for (name,value) in [
        ("cache-control","no-store"),("x-content-type-options","nosniff"),
        ("x-frame-options","DENY"),("referrer-policy","same-origin")
    ] {headers.insert(name,HeaderValue::from_static(value));}
    response
}
// Compare the HTTPS origin, normalizing the default port. HTTP/2 may put
// the authority in the request URI rather than a Host header.
fn https_authority(raw: &str) -> Option<String> {
    let authority = raw.parse::<axum::http::uri::Authority>().ok()?;
    if authority.as_str().contains('@') { return None; }
    let name = authority.as_str();
    let name = if authority.port_u16() == Some(443) {
        name.strip_suffix(":443").unwrap_or(name)
    } else { name };
    Some(name.to_ascii_lowercase())
}
fn same_origin(method:&Method,headers:&HeaderMap,uri:&Uri)->bool {
    if method==&Method::GET || method==&Method::HEAD || method==&Method::OPTIONS{return true;}
    let host = headers.get(header::HOST).and_then(|v|v.to_str().ok()).and_then(https_authority);
    let authority = uri.authority().and_then(|v|https_authority(v.as_str()));
    if let (Some(a),Some(h)) = (&authority,&host) { if a != h { return false; } }
    let Some(host) = authority.or(host) else { return false; };
    if let Some(value)=headers.get(header::ORIGIN){
        return value.to_str().ok().is_some_and(|s| {
            let Some(raw)=s.strip_prefix("https://") else {return false;};
            https_authority(raw).as_deref()==Some(host.as_str())
        });
    }
    if let Some(referer)=headers.get(header::REFERER){
        return referer.to_str().ok().and_then(|s|s.parse::<Uri>().ok()).is_some_and(|u|
            u.scheme_str()==Some("https") && u.authority().and_then(|a|https_authority(a.as_str())).as_deref()==Some(host.as_str()));
    }
    uri.path()=="/api/auth/login"
}
fn session_header(token:&str, age:u64)->Result<HeaderValue>{
    HeaderValue::from_str(&format!("{}={}; Max-Age={}; Path=/; Secure; HttpOnly; SameSite=Strict",auth::COOKIE,token,age))
        .map_err(|_|Error::internal("Unable to create cookie"))
}
fn session_cookie(headers:&HeaderMap)->&str{
    headers.get_all(header::COOKIE).iter().filter_map(|v|v.to_str().ok())
        .flat_map(|s|s.split(';')).filter_map(|s|s.trim().split_once('='))
        .find_map(|(k,v)|(k==auth::COOKIE).then_some(v)).unwrap_or("")
}
fn authenticated(state:&AppState,headers:&HeaderMap)->bool{
    auth::valid(&state.0.auth,session_cookie(headers))
}
#[derive(Deserialize)]
struct Credentials{username:String,password:String}
async fn login(state:&AppState,ip:IpAddr,req:Request<Body>)->Result<Response>{
    let bytes=to_bytes(req.into_body(),8192).await.map_err(|_|Error::bad("Invalid request"))?;
    let c:Credentials=serde_json::from_slice(&bytes).map_err(|_|Error::bad("Invalid request"))?;
    {
        let mut attempts=state.0.attempts.lock().unwrap_or_else(|e|e.into_inner());
        // Bound anonymous memory use in addition to the original per-IP limit.
        for a in attempts.values_mut(){while a.front().is_some_and(|t|t.elapsed()>=Duration::from_secs(900)){a.pop_front();}}
        attempts.retain(|_,a|!a.is_empty());
        if !attempts.contains_key(&ip)&&attempts.len()>=4096{return Err(Error::new(StatusCode::TOO_MANY_REQUESTS,"Too many login attempts"));}
        let a=attempts.entry(ip).or_default();
        if a.len()>=10{return Err(Error::new(StatusCode::TOO_MANY_REQUESTS,"Too many login attempts"));}
        a.push_back(Instant::now());
    }
    let permit=state.0.password_jobs.clone().try_acquire_owned().map_err(|_|Error::new(StatusCode::TOO_MANY_REQUESTS,"Too many login attempts"))?;
    let path=state.0.auth.clone();
    let verified=tokio::task::spawn_blocking(move||{
        let _permit=permit;
        c.username=="admin"&&auth::verify(&path,&c.password)
    }).await.map_err(|_|Error::internal("Authentication failed"))?;
    if !verified{return Err(Error::new(StatusCode::UNAUTHORIZED,"Invalid credentials"));}
    let token=auth::issue(&state.0.auth).ok_or_else(||Error::internal("Unable to create session"))?;
    state.0.attempts.lock().unwrap_or_else(|e|e.into_inner()).remove(&ip);
    let mut r=Json(json!({"ok":true})).into_response();
    r.headers_mut().insert(header::SET_COOKIE,session_header(&token,auth::TTL)?);
    Ok(r)
}
fn logout()->Response{
    let mut r=Json(json!({"ok":true})).into_response();
    r.headers_mut().insert(header::SET_COOKIE,HeaderValue::from_static("__Host-router_manager_session=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"));
    r
}
#[derive(Default,Deserialize)]
struct LogQuery{lines:Option<u32>}

async fn dispatch_inner(state:&AppState,ip:IpAddr,req:Request<Body>)->Result<Response>{
    let method=req.method().clone();let path=req.uri().path().to_owned();
    if !same_origin(&method,req.headers(),req.uri()){
        return Err(Error::new(StatusCode::FORBIDDEN,"Cross-origin requests are forbidden (Origin or Referer required)"));
    }
    // Only Kea's original read-only token-authenticated export is exempt.
    let public=(path=="/login"&&method==Method::GET)||(path=="/api/auth/login"&&method==Method::POST)||
        (path=="/api/kea/config/export"&&method==Method::GET);
    if !public&&!authenticated(state,req.headers()){
        if path.starts_with("/api/"){return Err(Error::new(StatusCode::UNAUTHORIZED,"Authentication required"));}
        return Ok(Redirect::to("/login").into_response());
    }
    if method==Method::POST&&path=="/api/auth/login"{return login(state,ip,req).await;}
    if method==Method::POST&&path=="/api/auth/logout"{return Ok(logout());}
    if method==Method::GET{
        let query=req.uri().query().unwrap_or("");
        match path.as_str(){
            "/login"=>return Ok(Html(LOGIN).into_response()),
            "/"=>return Ok(Html(INDEX).into_response()),
            "/api/health"=>return Ok(Json(json!({"status":"ok","hostname":monitor::hostname()})).into_response()),
            "/api/interfaces"=>return Ok(Json(monitor::interfaces().await?).into_response()),
            "/api/bridges"=>return Ok(Json(monitor::bridges(monitor::interfaces().await?)).into_response()),
            "/api/vlans"=>return Ok(Json(monitor::interfaces().await?.into_iter().filter(|n|monitor::strval(n,"category")=="vlans").collect::<Vec<_>>()).into_response()),
            "/api/dashboard"=>return Ok(Json(monitor::dashboard(&state.0.cpu).await?).into_response()),
            "/api/logs"=>{
                let q:LogQuery=serde_urlencoded::from_str(query).map_err(|_|Error::bad("Invalid log query"))?;
                return Ok(Json(monitor::logs(q.lines.unwrap_or(100)).await?).into_response());
            },
            "/api/connections"=>{
                let q:connections::Filters=serde_urlencoded::from_str(query).map_err(|_|Error::bad("Invalid connection query"))?;
                return Ok(Json(connections::endpoint(&state.0.conntrack,q).await?).into_response());
            },
            _=>()
        }
    }
    let authorization=req.headers().get(header::AUTHORIZATION).and_then(|v|v.to_str().ok()).unwrap_or("").to_owned();
    let body=if matches!(method.as_str(),"POST"|"PUT"|"DELETE"){
        let bytes=to_bytes(req.into_body(),MAX_BODY).await.map_err(|_|Error::new(StatusCode::PAYLOAD_TOO_LARGE,"Request too large"))?;
        if bytes.is_empty(){json!({})}else{serde_json::from_slice(&bytes).map_err(|_|Error::bad("Invalid JSON body"))?}
    }else{json!({})};
    let engine=state.0.engine.clone();
    // Independent task: a browser disconnect must not cancel a privileged
    // operation between installing files and committing/rolling back.
    tokio::spawn(async move{engine::dispatch(&engine,method.as_str(),&path,body,&authorization).await})
        .await.map_err(|_|Error::internal("Configuration task interrupted; verify system state"))?

}
async fn dispatch(State(state):State<AppState>,ConnectInfo(peer):ConnectInfo<SocketAddr>,req:Request<Body>)->Response{
    let r=match dispatch_inner(&state,peer.ip(),req).await{Ok(r)=>r,Err(e)=>e.into_response()};
    secure_headers(r)
}
#[tokio::main]
async fn main()->std::result::Result<(),Box<dyn std::error::Error>>{
    if std::env::args().any(|a|a=="--version"){println!("router-manager {} (native Rust)",env!("CARGO_PKG_VERSION"));return Ok(());}
    let addr:SocketAddr=std::env::var("ROUTER_MANAGER_LISTEN").unwrap_or_else(|_|"0.0.0.0:443".to_owned()).parse()?;
    let auth=PathBuf::from(auth::AUTH_FILE);
    if std::env::args().any(|a|a=="--set-password"){
        let password=rpassword::prompt_password("New Router Manager password (12+ characters): ")?;
        if password!=rpassword::prompt_password("Confirm password: ")?{return Err("Passwords do not match".into());}
        auth::set_password(&auth,&password).map_err(|e|std::io::Error::other(e.message))?;
        println!("Administrator password updated; previous sessions invalidated.");return Ok(());
    }
    if !auth.is_file(){return Err("Administrator password not configured; run router-manager --set-password first".into());}
    // Explicitly select the ring provider for both server and HTTPS client.
    // Never fall back to a plaintext listener if certificate loading fails.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls = RustlsConfig::from_pem_file(
        "/etc/router-manager/tls/server.pem",
        "/etc/router-manager/tls/server.key"
    ).await?;
    let state=AppState::new(auth);
    let listener=TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let server=axum_server::from_tcp_rustls(listener,tls)?;
    engine::startup().await.map_err(|e|std::io::Error::other(e.message))?;
    tokio::spawn(engine::sync_loop(state.0.engine.clone()));
    let router=Router::new().fallback(dispatch).with_state(state);
    eprintln!("Router Manager native Rust HTTPS listening on {addr}");
    server.serve(router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn origin_validation(){
        let uri:Uri="/api/config/apply".parse().unwrap();
        let mut h=HeaderMap::new();h.insert(header::HOST,HeaderValue::from_static("router.local:443"));
        assert!(!same_origin(&Method::PUT,&h,&uri));
        h.insert(header::ORIGIN,HeaderValue::from_static("https://router.local"));
        assert!(same_origin(&Method::PUT,&h,&uri));
        h.insert(header::ORIGIN,HeaderValue::from_static("http://router.local"));
        assert!(!same_origin(&Method::PUT,&h,&uri));
        h.insert(header::ORIGIN,HeaderValue::from_static("https://other.local"));
        assert!(!same_origin(&Method::PUT,&h,&uri));
        h.remove(header::ORIGIN);
        h.insert(header::REFERER,HeaderValue::from_static("https://router.local:443/"));
        assert!(same_origin(&Method::PUT,&h,&uri));
        h.remove(header::HOST);
        let h2:Uri="https://router.local/api/config/apply".parse().unwrap();
        assert!(same_origin(&Method::PUT,&h,&h2));
        h.insert(header::HOST,HeaderValue::from_static("other.local"));
        assert!(!same_origin(&Method::PUT,&h,&h2));
    }
    #[test]
    fn cookies_are_https_only(){
        let cookie=session_header("test",auth::TTL).unwrap();
        let cookie=cookie.to_str().unwrap();
        assert!(cookie.starts_with("__Host-router_manager_session="));
        assert!(cookie.contains("; Secure; HttpOnly; SameSite=Strict"));
        let r=logout();
        assert!(r.headers()[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0; Path=/; Secure"));
    }
    #[tokio::test]
    async fn anonymous_requests_cannot_access_dashboard_or_apply() {
        let state=AppState::new(PathBuf::from("/nonexistent-auth"));
        let r=Request::builder().uri("/api/dashboard").body(Body::empty()).unwrap();
        assert_eq!(dispatch_inner(&state,"127.0.0.1".parse().unwrap(),r).await.err().unwrap().status,StatusCode::UNAUTHORIZED);
        let r=Request::builder().method(Method::POST).uri("/api/config/apply")
            .header(header::HOST,"router.local").header(header::ORIGIN,"https://router.local").body(Body::empty()).unwrap();
        assert_eq!(dispatch_inner(&state,"127.0.0.1".parse().unwrap(),r).await.err().unwrap().status,StatusCode::UNAUTHORIZED);
    }
}
