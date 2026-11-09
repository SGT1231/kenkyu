use hmac::{Hmac, Mac};
use num_bigint_dig::BigUint;
use sha2::{Digest, Sha256};

/// HMAC-SHA256 用の型エイリアス
type HmacSha256 = Hmac<Sha256>;

/// BLS12-381 scalar field order q（big-endian）
const BLS12_381_SCALAR_ORDER_HEX: &str =
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";

/// マスター鍵 Ks から keyword_id 用の擬似ランダムシード s_w を導出する。
/// s_w = HMAC(Ks, keyword_id)
pub fn derive_sw(ks: &[u8; 32], keyword_id: &str) -> [u8; 32] {
    hmac256(ks, keyword_id.as_bytes())
}

/// マスター鍵 Kt から keyword_id 用の tag_w を導出する。
/// tag_w = HMAC(Kt, keyword_id)
pub fn derive_tag_w(kt: &[u8; 32], keyword_id: &str) -> [u8; 32] {
    hmac256(kt, keyword_id.as_bytes())
}

/// PRNG R(s_w || i) として SHA256 を使用し、32バイトの r_i を返す。
pub fn derive_ri(sw: &[u8; 32], i: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(sw);
    hasher.update(&i.to_be_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// m_i = id_i * r_i mod q を計算する。
/// id_i は path_token の hex 文字列を big-endian 整数として解釈したもの。
pub fn compute_mi(path_token: &str, ri: &[u8; 32]) -> BigUint {
    let id_bytes = hex::decode(path_token).expect("path_token must be valid hex");
    let id = BigUint::from_bytes_be(&id_bytes);
    let r = BigUint::from_bytes_be(ri);
    scalar_mod(&(id * r))
}

/// pos_i = F(tag_w, id_i || i) を HMAC-SHA256 で計算する。
pub fn compute_pos_i(tag_w: &[u8; 32], path_token: &str, i: u64) -> [u8; 32] {
    let mut data = Vec::new();
    data.extend_from_slice(path_token.as_bytes());
    data.extend_from_slice(&i.to_be_bytes());
    hmac256(tag_w, &data)
}

/// m_i のリストから m = Σ m_i mod q を計算し、32バイト big-endian で返す。
/// 注：FSPVDsse では BLS aggregate_verify に個別メッセージを使用するため、
/// 本関数は論文の集約メッセージ m の監査・ログ用途で残している。
#[allow(dead_code)]
pub fn aggregate_mi(mi_list: &[BigUint]) -> [u8; 32] {
    let sum: BigUint = mi_list.iter().sum();
    biguint_to_bytes32(&scalar_mod(&sum))
}

fn hmac256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key length invalid");
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn scalar_order() -> BigUint {
    BigUint::from_bytes_be(&hex::decode(BLS12_381_SCALAR_ORDER_HEX).unwrap())
}

fn scalar_mod(x: &BigUint) -> BigUint {
    x % scalar_order()
}

pub fn biguint_to_bytes32(x: &BigUint) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let x_bytes = x.to_bytes_be();
    assert!(
        x_bytes.len() <= 32,
        "scalar value exceeds 32 bytes after mod q"
    );
    bytes[32 - x_bytes.len()..].copy_from_slice(&x_bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sw_tag_w_derivation() {
        let ks = [1u8; 32];
        let kt = [2u8; 32];
        let sw1 = derive_sw(&ks, "kw1");
        let sw2 = derive_sw(&ks, "kw2");
        let tag1 = derive_tag_w(&kt, "kw1");
        let tag2 = derive_tag_w(&kt, "kw2");
        assert_ne!(sw1, sw2);
        assert_ne!(tag1, tag2);
        assert_ne!(sw1, tag1);
    }

    #[test]
    fn test_ri_and_mi_deterministic() {
        let sw = [3u8; 32];
        let pt = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        let ri1 = derive_ri(&sw, 1);
        let ri2 = derive_ri(&sw, 1);
        let ri3 = derive_ri(&sw, 2);
        assert_eq!(ri1, ri2);
        assert_ne!(ri1, ri3);

        let mi1 = compute_mi(pt, &ri1);
        let mi2 = compute_mi(pt, &ri1);
        assert_eq!(mi1, mi2);
    }

    #[test]
    fn test_pos_i_deterministic() {
        let tag_w = [4u8; 32];
        let pt = "aabbccdd";
        let pos1 = compute_pos_i(&tag_w, pt, 1);
        let pos2 = compute_pos_i(&tag_w, pt, 1);
        let pos3 = compute_pos_i(&tag_w, pt, 2);
        assert_eq!(pos1, pos2);
        assert_ne!(pos1, pos3);
    }
}
