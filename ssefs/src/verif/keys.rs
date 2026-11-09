use blst::min_pk::*;
use rand::Rng;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

const KEY_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs");
const SK_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs/bls_secret.key");
const PK_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs/bls_public.key");

static SECRET_KEY: OnceLock<SecretKey> = OnceLock::new();
static PUBLIC_KEY: OnceLock<PublicKey> = OnceLock::new();

/// BLS 鍵を初期化する。既存の鍵ファイルがあれば読み込み、なければ生成する。
pub fn init() -> Result<(), Box<dyn std::error::Error>> {
    let sk = load_or_create_sk()?;
    let pk = sk.sk_to_pk();
    SECRET_KEY
        .set(sk)
        .map_err(|_| "BLS secret key already initialized".to_string())?;
    PUBLIC_KEY
        .set(pk)
        .map_err(|_| "BLS public key already initialized".to_string())?;
    Ok(())
}

/// 初期化済み BLS 秘密鍵を取得する。
pub fn secret_key() -> &'static SecretKey {
    SECRET_KEY
        .get()
        .expect("BLS secret key not initialized. Call verif::keys::init() first.")
}

/// 初期化済み BLS 公開鍵を取得する。
pub fn public_key() -> &'static PublicKey {
    PUBLIC_KEY
        .get()
        .expect("BLS public key not initialized. Call verif::keys::init() first.")
}

fn load_or_create_sk() -> Result<SecretKey, Box<dyn std::error::Error>> {
    let sk_path = Path::new(SK_FILE);

    if sk_path.exists() {
        let bytes = fs::read(sk_path)
            .map_err(|e| format!("Failed to read BLS secret key: {}", e))?;
        if bytes.len() != 32 {
            return Err(format!("Invalid BLS secret key length: {}", bytes.len()).into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        SecretKey::from_bytes(&arr)
            .map_err(|e| format!("Failed to parse BLS secret key: {:?}", e).into())
    } else {
        let mut ikm = [0u8; 32];
        rand::thread_rng().fill(&mut ikm);
        let sk = SecretKey::key_gen(&ikm, &[])
            .map_err(|e| format!("Failed to generate BLS secret key: {:?}", e))?;

        fs::create_dir_all(KEY_DIR)
            .map_err(|e| format!("Failed to create directory {}: {}", KEY_DIR, e))?;
        fs::write(sk_path, sk.serialize())
            .map_err(|e| format!("Failed to write BLS secret key: {}", e))?;
        fs::write(Path::new(PK_FILE), sk.sk_to_pk().serialize())
            .map_err(|e| format!("Failed to write BLS public key: {}", e))?;

        Ok(sk)
    }
}
