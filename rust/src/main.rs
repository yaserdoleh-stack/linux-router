//! Native Rust Router Manager HTTP service; no Python engine.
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
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::Semaphore};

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
fn same_origin(method:&Method,headers:&HeaderMap,path:&str)->bool {
    if method==&Method::GET || method==&Method::HEAD || method==&Method::OPTIONS{return true;}
    let Some(host)=headers.get(header::HOST).and_then(|v|v.to_str().ok()) else{return false;};
    let origins=[format!("http://{host}"),format!("https://{host}")];
    if let Some(origin)=headers.get(header::ORIGIN){
        return origin.to_str().is_ok_and(|s|origins.iter().any(|o|o==s));
    }
    if let Some(referer)=headers.get(header::REFERER){
        return referer.to_str().is_ok_and(|s|origins.iter().any(|o|s.starts_with(&format!("{o}/"))));
    }
    path=="/api/auth/login"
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
    r.headers_mut().insert(header::SET_COOKIE,HeaderValue::from_str(&format!("{}={}; Max-Age={}; Path=/; HttpOnly; SameSite=Strict",auth::COOKIE,token,auth::TTL))
        .map_err(|_|Error::internal("Unable to create cookie"))?);
    Ok(r)
}
fn logout()->Response{
    let mut r=Json(json!({"ok":true})).into_response();
    r.headers_mut().insert(header::SET_COOKIE,HeaderValue::from_static("router_manager_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"));
    r
}
#[derive(Default,Deserialize)]
struct LogQuery{lines:Option<u32>}

async fn dispatch_inner(state:&AppState,ip:IpAddr,req:Request<Body>)->Result<Response>{
    let method=req.method().clone();let path=req.uri().path().to_owned();
    if !same_origin(&method,req.headers(),&path){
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
    let addr:SocketAddr=std::env::var("ROUTER_MANAGER_LISTEN").unwrap_or_else(|_|"0.0.0.0:80".to_owned()).parse()?;
    let auth=PathBuf::from(auth::AUTH_FILE);
    if std::env::args().any(|a|a=="--set-password"){
        let password=rpassword::prompt_password("New Router Manager password (12+ characters): ")?;
        if password!=rpassword::prompt_password("Confirm password: ")?{return Err("Passwords do not match".into());}
        auth::set_password(&auth,&password).map_err(|e|std::io::Error::other(e.message))?;
        println!("Administrator password updated; previous sessions invalidated.");return Ok(());
    }
    if !auth.is_file(){return Err("Administrator password not configured; run router-manager --set-password first".into());}
    let state=AppState::new(auth);
    let listener=TcpListener::bind(addr).await?;
    engine::startup().await.map_err(|e|std::io::Error::other(e.message))?;
    tokio::spawn(engine::sync_loop(state.0.engine.clone()));
    let router=Router::new().fallback(dispatch).with_state(state);
    eprintln!("Router Manager native Rust listening on {addr}");
    axum::serve(listener,router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn origin_validation(){
        let mut h=HeaderMap::new();h.insert(header::HOST,HeaderValue::from_static("router.local"));
        assert!(!same_origin(&Method::PUT,&h,"/api/config/apply"));
        h.insert(header::ORIGIN,HeaderValue::from_static("http://router.local"));
        assert!(same_origin(&Method::PUT,&h,"/api/config/apply"));
        h.insert(header::ORIGIN,HeaderValue::from_static("http://other.local"));
        assert!(!same_origin(&Method::PUT,&h,"/api/config/apply"));
    }
    #[tokio::test]
    async fn anonymous_requests_cannot_access_dashboard_or_apply() {
        let state=AppState::new(PathBuf::from("/nonexistent-auth"));
        let r=Request::builder().uri("/api/dashboard").body(Body::empty()).unwrap();
        assert_eq!(dispatch_inner(&state,"127.0.0.1".parse().unwrap(),r).await.err().unwrap().status,StatusCode::UNAUTHORIZED);
        let r=Request::builder().method(Method::POST).uri("/api/config/apply")
            .header(header::HOST,"router.local").header(header::ORIGIN,"http://router.local").body(Body::empty()).unwrap();
        assert_eq!(dispatch_inner(&state,"127.0.0.1".parse().unwrap(),r).await.err().unwrap().status,StatusCode::UNAUTHORIZED);
    }
}
