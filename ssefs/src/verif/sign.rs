use base64::{engine::general_purpose, Engine as _};
use blst::min_pk::SecretKey;

use super::params;

/// 1エントリの FSPVDsse 署名を生成する。
/// 返り値: (pos_i, sigma_i の Base64)
pub fn sign_entry(
    sk: &SecretKey,
    path_token: &str,
    sw: &[u8; 32],
    tag_w: &[u8; 32],
    i: u64,
) -> ([u8; 32], String) {
    let ri = params::derive_ri(sw, i);
    let mi = params::compute_mi(path_token, &ri);
    let m_bytes = params::biguint_to_bytes32(&mi);
    let sigma = sk.sign(&m_bytes, &[], &[]);
    let pos = params::compute_pos_i(tag_w, path_token, i);
    (pos, general_purpose::STANDARD.encode(sigma.to_bytes()))
}
