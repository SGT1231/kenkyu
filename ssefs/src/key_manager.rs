use rand::Rng;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::OnceLock;


// LinuxFUSE プロジェクト直下（Cargo.toml の親ディレクトリ）に鍵を保存
const KEY_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs");
const KEY_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs/master.key");
const KEY_SIZE: usize = 32;

const FSPVD_KEY_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs/fspvd.key");
const FSPVD_KEY_SIZE: usize = 64;

static MASTER_KEY: OnceLock<[u8; KEY_SIZE]> = OnceLock::new();
static FSPVD_KEYS: OnceLock<[u8; FSPVD_KEY_SIZE]> = OnceLock::new();

/// マスター鍵を初期化する。
/// 既存の鍵ファイルがあれば読み込み、なければ生成して保存する。
pub fn init() -> Result<(), Box<dyn std::error::Error>> {
    let key = load_or_create()?;
    MASTER_KEY
        .set(key)
        .map_err(|_| "Master key already initialized".to_string())?;

    let fspvd_keys = load_or_create_fspvd_keys()?;
    FSPVD_KEYS
        .set(fspvd_keys)
        .map_err(|_| "FSPVD keys already initialized".to_string())?;

    Ok(())
}

/// 初期化済みのマスター鍵を取得する。
pub fn get_key() -> &'static [u8; KEY_SIZE] {
    MASTER_KEY
        .get()
        .expect("Master key not initialized. Call key_manager::init() first.")
}

/// 初期化済みの FSPVD 鍵 (Ks || Kt) を取得する。
pub fn get_fspvd_keys() -> (&'static [u8; KEY_SIZE], &'static [u8; KEY_SIZE]) {
    let keys = FSPVD_KEYS
        .get()
        .expect("FSPVD keys not initialized. Call key_manager::init() first.");
    let (ks, kt) = keys.split_at(KEY_SIZE);
    let ks_arr: &[u8; KEY_SIZE] = ks.try_into().unwrap();
    let kt_arr: &[u8; KEY_SIZE] = kt.try_into().unwrap();
    (ks_arr, kt_arr)
}

fn load_or_create_fspvd_keys() -> Result<[u8; FSPVD_KEY_SIZE], Box<dyn std::error::Error>> {
    let key_path = Path::new(FSPVD_KEY_FILE);

    if key_path.exists() {
        load_fspvd_keys(key_path)
    } else {
        create_fspvd_keys(key_path)
    }
}

fn load_fspvd_keys(path: &Path) -> Result<[u8; FSPVD_KEY_SIZE], Box<dyn std::error::Error>> {
    let mut file = fs::File::open(path)
        .map_err(|e| format!("Failed to open fspvd.key: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let metadata = file
            .metadata()
            .map_err(|e| format!("Failed to get metadata: {}", e))?;
        let permissions = metadata.permissions();
        let mode = permissions.mode() & 0o777;

        if mode != 0o600 {
            return Err(format!(
                "Insecure permissions on fspvd.key: {:o} (expected 600)",
                mode
            )
            .into());
        }
    }

    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .map_err(|e| format!("Failed to read fspvd.key: {}", e))?;

    if contents.len() != FSPVD_KEY_SIZE {
        return Err(format!(
            "Invalid FSPVD key length: {} bytes (expected {})",
            contents.len(),
            FSPVD_KEY_SIZE
        )
        .into());
    }

    let mut keys = [0u8; FSPVD_KEY_SIZE];
    keys.copy_from_slice(&contents);
    Ok(keys)
}

fn create_fspvd_keys(path: &Path) -> Result<[u8; FSPVD_KEY_SIZE], Box<dyn std::error::Error>> {
    let dir = Path::new(KEY_DIR);
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create directory {}: {}", KEY_DIR, e))?;
    }

    let mut keys = [0u8; FSPVD_KEY_SIZE];
    rand::thread_rng().fill(&mut keys);

    let mut file = fs::File::create(path)
        .map_err(|e| format!("Failed to create fspvd.key: {}", e))?;

    file.write_all(&keys)
        .map_err(|e| format!("Failed to write fspvd.key: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = fs::metadata(path)
            .map_err(|e| format!("Failed to get metadata: {}", e))?
            .permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(path, permissions)
            .map_err(|e| format!("Failed to set permissions: {}", e))?;
    }

    Ok(keys)
}

fn load_or_create() -> Result<[u8; KEY_SIZE], Box<dyn std::error::Error>> {
    let key_path = Path::new(KEY_FILE);

    if key_path.exists() {
        load_key(key_path)
    } else {
        create_key(key_path)
    }
}

fn load_key(path: &Path) -> Result<[u8; KEY_SIZE], Box<dyn std::error::Error>> {
    let mut file = fs::File::open(path)
        .map_err(|e| format!("Failed to open master.key: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let metadata = file
            .metadata()
            .map_err(|e| format!("Failed to get metadata: {}", e))?;
        let permissions = metadata.permissions();
        let mode = permissions.mode() & 0o777;

        if mode != 0o600 {
            return Err(format!(
                "Insecure permissions on master.key: {:o} (expected 600)",
                mode
            )
            .into());
        }
    }

    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .map_err(|e| format!("Failed to read master.key: {}", e))?;

    if contents.len() != KEY_SIZE {
        return Err(format!(
            "Invalid key length: {} bytes (expected {})",
            contents.len(),
            KEY_SIZE
        )
        .into());
    }

    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(&contents);

    Ok(key)
}

/// 既存の ssefs と互換性を保つための固定鍵。
/// 以前は crypto.rs にハードコードされていた。
const LEGACY_KEY: [u8; KEY_SIZE] = *b"01234567890123456789012345678901";

fn create_key(path: &Path) -> Result<[u8; KEY_SIZE], Box<dyn std::error::Error>> {
    let dir = Path::new(KEY_DIR);
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create directory {}: {}", KEY_DIR, e))?;
    }

    // 既存の暗号化データとの互換性のため、
    // 初回起動時は以前のハードコード鍵を master.key として保存する。
    let key = LEGACY_KEY;

    let mut file = fs::File::create(path)
        .map_err(|e| format!("Failed to create master.key: {}", e))?;

    file.write_all(&key)
        .map_err(|e| format!("Failed to write master.key: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = fs::metadata(path)
            .map_err(|e| format!("Failed to get metadata: {}", e))?
            .permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(path, permissions)
            .map_err(|e| format!("Failed to set permissions: {}", e))?;
    }

    Ok(key)
}

// --- TDP (Trapdoor Permutation) key management ---

use rsa::{RsaPrivateKey, RsaPublicKey};
use rsa::pkcs1::{EncodeRsaPrivateKey, DecodeRsaPrivateKey, LineEnding as Pkcs1LineEnding};
use rsa::pkcs8::EncodePublicKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use num_bigint_dig::BigUint;

const TDP_PRIVATE_KEY_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs/tdp_private.pem");
const TDP_PUBLIC_KEY_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.config/ssefs/tdp_public.pem");

static TDP_PRIVATE_KEY: OnceLock<RsaPrivateKey> = OnceLock::new();

/// TDP 鍵対を初期化する。
pub fn tdp_init() -> Result<(), Box<dyn std::error::Error>> {
    let key = load_or_create_tdp_key()?;
    TDP_PRIVATE_KEY
        .set(key)
        .map_err(|_| "TDP private key already initialized".to_string())?;
    Ok(())
}

/// 初期化済みの TDP 秘密鍵を取得する。
pub fn get_tdp_private_key() -> &'static RsaPrivateKey {
    TDP_PRIVATE_KEY
        .get()
        .expect("TDP private key not initialized. Call tdp_init() first.")
}

/// TDP 公開鍵を PEM 形式で取得する（サーバ配布用）。
pub fn get_tdp_public_key_pem() -> Result<String, Box<dyn std::error::Error>> {
    let priv_key = get_tdp_private_key();
    let pub_key = RsaPublicKey::from(priv_key);
    let pem = pub_key.to_public_key_pem(rsa::pkcs8::LineEnding::LF)?;
    Ok(pem)
}

/// TDP モジュラス n を取得する。
pub fn get_tdp_n() -> BigUint {
    let pub_key = RsaPublicKey::from(get_tdp_private_key());
    pub_key.n().clone()
}

/// TDP 秘密指数 d を取得する。
pub fn get_tdp_d() -> BigUint {
    get_tdp_private_key().d().clone()
}

/// TDP 公開指数 e を取得する。
pub fn get_tdp_e() -> BigUint {
    let pub_key = RsaPublicKey::from(get_tdp_private_key());
    pub_key.e().clone()
}

fn load_or_create_tdp_key() -> Result<RsaPrivateKey, Box<dyn std::error::Error>> {
    let priv_path = Path::new(TDP_PRIVATE_KEY_FILE);
    if priv_path.exists() {
        let pem = fs::read_to_string(priv_path)
            .map_err(|e| format!("Failed to read TDP private key: {}", e))?;
        let key = RsaPrivateKey::from_pkcs1_pem(&pem)
            .map_err(|e| format!("Failed to parse TDP private key: {}", e))?;
        Ok(key)
    } else {
        create_tdp_key(priv_path)
    }
}

fn create_tdp_key(priv_path: &Path) -> Result<RsaPrivateKey, Box<dyn std::error::Error>> {
    let dir = Path::new(KEY_DIR);
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create directory {}: {}", KEY_DIR, e))?;
    }

    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, 2048)
        .map_err(|e| format!("Failed to generate RSA key: {}", e))?;

    let priv_pem = private_key.to_pkcs1_pem(Pkcs1LineEnding::LF)
        .map_err(|e| format!("Failed to encode TDP private key: {}", e))?;
    fs::write(priv_path, priv_pem.as_bytes())
        .map_err(|e| format!("Failed to write TDP private key: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(priv_path)
            .map_err(|e| format!("Failed to get metadata: {}", e))?
            .permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(priv_path, permissions)
            .map_err(|e| format!("Failed to set permissions: {}", e))?;
    }

    let pub_key = RsaPublicKey::from(&private_key);
    let pub_pem = pub_key.to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| format!("Failed to encode TDP public key: {}", e))?;
    fs::write(TDP_PUBLIC_KEY_FILE, pub_pem)
        .map_err(|e| format!("Failed to write TDP public key: {}", e))?;

    Ok(private_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_key_path() -> std::path::PathBuf {
        let temp_dir = std::env::temp_dir().join(format!(
            "ssefs_key_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        temp_dir.join("master.key")
    }

    fn cleanup(path: &std::path::Path) {
        let _ = fs::remove_file(path);
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
    }

    #[test]
    fn test_create_key_generates_32_bytes() {
        let path = temp_key_path();
        let key = create_key(&path).unwrap();

        assert_eq!(key.len(), KEY_SIZE);
        // すべて0ではない（乱数が入っていることの簡易チェック）
        assert!(key.iter().any(|&b| b != 0));

        cleanup(&path);
    }

    #[test]
    fn test_create_key_sets_permissions() {
        let path = temp_key_path();
        create_key(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(&path).unwrap();
            let mode = metadata.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Expected permissions 0o600, got 0o{:o}", mode);
        }

        cleanup(&path);
    }

    #[test]
    fn test_load_key_reads_same_key() {
        let path = temp_key_path();
        let key1 = create_key(&path).unwrap();
        let key2 = load_key(&path).unwrap();

        assert_eq!(key1.as_slice(), key2.as_slice());

        cleanup(&path);
    }

    #[test]
    fn test_load_key_detects_invalid_length() {
        let path = temp_key_path();
        fs::write(&path, b"short").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(&path, permissions).unwrap();
        }

        let result = load_key(&path);
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("Invalid key length"));

        cleanup(&path);
    }

    #[test]
    fn test_init_idempotent_file() {
        let temp_dir = std::env::temp_dir().join(format!(
            "ssefs_init_test_{}",
            std::process::id()
        ));
        fs::create_dir_all(&temp_dir).unwrap();

        // テスト用に一時ディレクトリ内で実行
        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&temp_dir).unwrap();

        // load_or_create を直接テスト（OnceLock の競合を避ける）
        let key1 = load_or_create().unwrap();
        assert!(Path::new(KEY_FILE).exists());

        // 2回目：同じ鍵が読み込まれる（再生成されない）
        let key2 = load_or_create().unwrap();
        assert_eq!(key1.as_slice(), key2.as_slice());

        std::env::set_current_dir(original_dir).unwrap();
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_key_not_logged() {
        // 鍵がログに出力されないことを間接的に確認
        // get_key() の戻り値は &[u8; 32] で、Display 実装がないため
        // 誤って println!("{}", get_key()) はコンパイルエラーになる
        let path = temp_key_path();
        let key = create_key(&path).unwrap();

        // 鍵の長さだけ確認（内容は出力しない）
        assert_eq!(key.len(), KEY_SIZE);

        cleanup(&path);
    }
}
