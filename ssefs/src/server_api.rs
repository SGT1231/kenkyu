use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct AddRequest {
    ut: String,
    ciphertext: String,
}

#[derive(Serialize)]
struct UploadRequest {
    filename: String,
    content: String,
    gid: u32,
    mode: u32,
}

#[derive(Serialize)]
struct MkdirRequest {
    filename: String,
    gid: u32,
    mode: u32,
}

#[derive(Deserialize, Debug)]
pub struct SearchResult {
    pub files: Vec<String>,
    #[serde(default)]
    pub server_chain_ms: f64,
    #[serde(default)]
    pub server_crypto_ms: f64,
}

#[derive(Deserialize)]
pub struct StatResult {
    pub size: u64,
    pub is_dir: bool,

    pub mode: u32,

    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,

    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    
    pub blocks: u64,
    pub blksize: u32,
    pub rdev: u32,
}

#[derive(Serialize)]
struct SetattrRequest {
    token: String,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    atime: Option<i64>,
    mtime: Option<i64>,
    ctime: Option<i64>,
    size: Option<u64>,
}

#[derive(Serialize)]
struct SearchRequest {
    st: String,
    dk: String,
    counter: u64,
}

#[derive(Serialize)]
struct RemoveIndexRequest {
    ut: String,
}

#[derive(Serialize)]
struct DeleteStorageRequest {
    path_token: String,
}

#[derive(Serialize)]
struct RenameRequest {
    old_path_token: String,
    new_path_token: String,
    is_dir: bool,
}

#[derive(Serialize)]
struct BatchRenameEntry {
    old_path_token: String,
    new_path_token: String,
    is_dir: bool,
}

#[derive(Serialize)]
struct BatchRenameRequest {
    entries: Vec<BatchRenameEntry>,
}

use crate::crypto;

pub fn add_index(
    ut: &str,
    ciphertext: &str,
) -> Result<(), Box<dyn std::error::Error>>
{
    let req = AddRequest {
        ut: ut.to_string(),
        ciphertext: ciphertext.to_string(),
    };

    let client = reqwest::blocking::Client::new();

    let response = client
        .post("http://192.168.11.8:2226/add")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "add_index failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}

pub fn search(
    st: &str,
    dk: &str,
    counter: u64,
) -> Result<(SearchResult, f64), Box<dyn std::error::Error>>
{
    let req = SearchRequest {
        st: st.to_string(),
        dk: dk.to_string(),
        counter,
    };

    let client = reqwest::blocking::Client::new();

    let http_start = std::time::Instant::now();
    let res = client
        .post("http://192.168.11.8:2226/search")
        .json(&req)
        .send()?;

    let result: SearchResult = res.json()?;
    let http_ms = http_start.elapsed().as_secs_f64() * 1000.0;

    log::debug!(
        "[search API] counter={} http_total={:.3}ms server_chain={:.3}ms server_crypto={:.3}ms",
        counter, http_ms, result.server_chain_ms, result.server_crypto_ms
    );

    Ok((result, http_ms))
}

pub fn setattr(
    token: &str,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    atime: Option<i64>,
    mtime: Option<i64>,
    ctime: Option<i64>,
    size: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = SetattrRequest {
        token: token.to_string(),
        mode,
        uid,
        gid,
        atime,
        mtime,
        ctime,
        size,
    };

    let client = reqwest::blocking::Client::new();

    let response = client
        .post("http://192.168.11.8:2226/setattr")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "setattr failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}

pub fn upload(
    filename: &str,
    content: &str,
    gid: u32,
    mode: u32,
) -> Result<(), Box<dyn std::error::Error>> {

    let req = UploadRequest {
        filename: filename.to_string(),
        content: content.to_string(),
        gid,
        mode,
    };

    let client = reqwest::blocking::Client::new();

    log::debug!(
        "upload filename={} content={:?} gid={} mode={:o}",
        filename,
        content,
        gid,
        mode,
    );

    let response = client
        .post("http://192.168.11.8:2226/upload")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "upload failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}

pub fn mkdir(
    filename: &str,
    gid: u32,
    mode: u32,
) -> Result<(), Box<dyn std::error::Error>> {

    let req = MkdirRequest {
        filename: filename.to_string(),
        gid,
        mode,
    };

    let client = reqwest::blocking::Client::new();

    log::debug!(
        "upload foldername={} gid={} mode={:o}",
        filename,
        gid,
        mode,
    );

    let response = client
        .post("http://192.168.11.8:2226/mkdir")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "mkdir failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}

pub fn download(
    token: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>>
{
    let url =
        format!(
            "http://192.168.11.8:2226/download?token={}",
            token
        );

    let response =
        reqwest::blocking::get(url)?;

    if !response.status().is_success() {
        return Err(
            format!(
                "download failed: {}",
                response.status()
            )
            .into()
        );
    }

    let encoded = response.text()?;
    let plaintext = crypto::decrypt_bytes(&encoded)?;

    Ok(plaintext)
}

pub fn get_by_ut(
    ut: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let url = format!(
        "http://192.168.11.8:2226/get_by_ut?ut={}",
        ut
    );

    let response = reqwest::blocking::get(&url)?;

    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }

    if !response.status().is_success() {
        return Err(
            format!(
                "get_by_ut failed: {}",
                response.status()
            )
            .into(),
        );
    }

    let ciphertext = response.text()?;

    Ok(Some(ciphertext))
}

pub fn remove_index(
    ut: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = RemoveIndexRequest {
        ut: ut.to_string(),
    };

    let client = reqwest::blocking::Client::new();

    let response = client
        .post("http://192.168.11.8:2226/remove_index")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "remove_index failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}

pub fn delete_storage(
    path_token: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = DeleteStorageRequest {
        path_token: path_token.to_string(),
    };

    let client = reqwest::blocking::Client::new();

    let response = client
        .post("http://192.168.11.8:2226/delete_storage")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "delete_storage failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}

pub fn rename(
    old_path_token: &str,
    new_path_token: &str,
    is_dir: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = RenameRequest {
        old_path_token: old_path_token.to_string(),
        new_path_token: new_path_token.to_string(),
        is_dir,
    };

    let client = reqwest::blocking::Client::new();

    let response = client
        .post("http://192.168.11.8:2226/rename")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "rename failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}

pub fn batch_rename(
    entries: &[(String, String, bool)],
) -> Result<(), Box<dyn std::error::Error>> {
    if entries.is_empty() {
        return Ok(());
    }

    let req_entries: Vec<BatchRenameEntry> = entries
        .iter()
        .map(|(old, new, is_dir)| BatchRenameEntry {
            old_path_token: old.clone(),
            new_path_token: new.clone(),
            is_dir: *is_dir,
        })
        .collect();

    let req = BatchRenameRequest {
        entries: req_entries,
    };

    let client = reqwest::blocking::Client::new();

    let response = client
        .post("http://192.168.11.8:2226/batch_rename")
        .json(&req)
        .send()?;

    if !response.status().is_success() {
        return Err(
            format!(
                "batch_rename failed: {}",
                response.status()
            )
            .into(),
        );
    }

    Ok(())
}