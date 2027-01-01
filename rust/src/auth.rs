//! Backward-compatible passwords and HTTPS-only sessions.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use sha2::Sha256;
use std::{fs, path::Path, time::{SystemTime, UNIX_EPOCH}};
use subtle::ConstantTimeEq;

pub const COOKIE: &str = "__Host-router_manager_session";
pub const TTL: u64 = 28800;
pub const AUTH_FILE: &str = "/var/lib/router-manager/auth.json";
type HmacSha256 = Hmac<Sha256>;

#[derive(Deserialize)]
struct Auth {
    salt: String,
    hash: String,
    secret: String,
    iterations: u32,
}

fn read(path: &Path) -> Option<Auth> {
    let a: Auth = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    if !(100_000..=5_000_000).contains(&a.iterations) { return None; }
    Some(a)
}
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}
pub fn verify(path: &Path, password: &str) -> bool {
    if password.len() > 4096 { return false; }
    let Some(a) = read(path) else { return false; };
    let (Ok(salt), Ok(expected)) = (B64.decode(a.salt), B64.decode(a.hash)) else { return false; };
    if expected.len() != 32 || salt.len() < 16 { return false; }
    let mut digest = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, a.iterations, &mut digest);
    bool::from(digest.as_slice().ct_eq(expected.as_slice()))
}
fn mac(secret: &str, payload: &[u8]) -> Option<HmacSha256> {
    let key = B64.decode(secret).ok()?;
    if key.len() != 32 { return None; }
    let mut h = HmacSha256::new_from_slice(&key).ok()?;
    h.update(payload);
    Some(h)
}
pub fn issue(path: &Path) -> Option<String> {
    let a = read(path)?;
    let mut bytes = [0u8; 12];
    OsRng.try_fill_bytes(&mut bytes).ok()?;
    let nonce = bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("");
    let payload = format!("https-v1:admin:{}:{}", now() + TTL, nonce);
    let signature = mac(&a.secret, payload.as_bytes())?.finalize().into_bytes();
    Some(format!("{}.{}", B64.encode(payload), B64.encode(signature)))
}
pub fn valid(path: &Path, token: &str) -> bool {
    if token.len() > 512 { return false; }
    let Some(a) = read(path) else { return false; };
    let Some((p, s)) = token.split_once('.') else { return false; };
    let (Ok(payload), Ok(signature)) = (B64.decode(p), B64.decode(s)) else { return false; };
    let Some(h) = mac(&a.secret, &payload) else { return false; };
    if h.verify_slice(&signature).is_err() { return false; }
    let Ok(text) = std::str::from_utf8(&payload) else { return false; };
    let fields: Vec<_> = text.split(':').collect();
    fields.len() == 4 && fields[0] == "https-v1" && fields[1] == "admin" && !fields[3].is_empty()
        && fields[2].parse::<u64>().is_ok_and(|n| n >= now())
}
pub fn set_password(path:&Path,password:&str)->crate::Result<()>{
    if password.chars().count()<12||password.len()>4096{return Err(crate::Error::bad("Use 12 or more characters (maximum 4096 bytes)"));}
    let mut salt=[0u8;24];let mut secret=[0u8;32];let mut digest=[0u8;32];
    OsRng.try_fill_bytes(&mut salt).map_err(crate::store::io)?;
    OsRng.try_fill_bytes(&mut secret).map_err(crate::store::io)?;
    pbkdf2_hmac::<Sha256>(password.as_bytes(),&salt,600000,&mut digest);
    let data=serde_json::json!({"salt":B64.encode(salt),"hash":B64.encode(digest),"secret":B64.encode(secret),"iterations":600000});
    let parent=path.parent().ok_or_else(||crate::Error::internal("Invalid auth path"))?;
    fs::create_dir_all(parent).map_err(crate::store::io)?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(parent,fs::Permissions::from_mode(0o700)).map_err(crate::store::io)?;
    crate::store::atomic(path,&serde_json::to_vec_pretty(&data).map_err(crate::store::io)?,0o600)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_hmac_vector() {
        let a = Auth {salt: String::new(), hash: String::new(), secret: B64.encode([0u8; 32]), iterations: 600000};
        let h = mac(&a.secret, b"admin:1900000000:abcd").unwrap().finalize().into_bytes();
        assert_eq!(B64.encode(h), "84XWxDaQ3MgqwaxAKm4g9O1TKI-t4ii91NaW8svHb1E");
    }

    #[test]
    fn verify_original_auth_json_and_session() {
        use serde_json::json;
        let path = std::env::temp_dir().join(format!("router-auth-rust-test-{}.json", std::process::id()));
        let auth = json!({"salt":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX","hash":"0-pc7zlIbdiHWpzkQIrYT7z5DwjAmTVKU7ycfeqPcPs","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","iterations":600000});
        fs::write(&path,auth.to_string()).unwrap();
        assert!(verify(&path,"test-password-123"));
        assert!(!verify(&path,"wrong"));
        let token=issue(&path).unwrap();
        assert!(valid(&path,&token));
        assert!(!valid(&path,&format!("{token}x")));
        // A previously intercepted HTTP session must not be reusable over TLS.
        let legacy=format!("admin:{}:legacy",now()+TTL);
        let signature=mac(auth["secret"].as_str().unwrap(),legacy.as_bytes()).unwrap().finalize().into_bytes();
        let legacy_token=format!("{}.{}",B64.encode(legacy),B64.encode(signature));
        assert!(!valid(&path,&legacy_token));
        fs::remove_file(&path).unwrap();
    }
}
