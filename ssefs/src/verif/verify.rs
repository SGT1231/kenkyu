use base64::{engine::general_purpose, Engine as _};
use blst::min_pk::{PublicKey, Signature};

use super::params;

/// 検索結果の path_token リストから m = Σ m_i mod q を再計算する。
/// path_tokens[k] は追加順 i = counter - k に対応する（最新が先頭）。
///
/// 注：実際の BLS aggregate signature 検証では個別メッセージ m_i を使うため、
/// 本関数は主に監査・ログ用途で使用する。
#[allow(dead_code)]
pub fn compute_m(path_tokens: &[String], sw: &[u8; 32], counter: u64) -> Result<[u8; 32], String> {
    let mut mi_list = Vec::with_capacity(path_tokens.len());
    for (k, path_token) in path_tokens.iter().enumerate() {
        let i = counter.checked_sub(k as u64).ok_or("invalid counter/k")?;
        let ri = params::derive_ri(sw, i);
        let mi = params::compute_mi(path_token, &ri);
        mi_list.push(mi);
    }
    Ok(params::aggregate_mi(&mi_list))
}

/// indices を明示的に指定して個別メッセージ m_i を計算する。
/// indices が Some の場合、path_tokens[k] は追加順 indices[k] に対応する。
/// indices が None の場合、従来どおり path_tokens[k] は追加順 counter - k に対応する。
/// これにより Cloud が結果を任意の順序で返しても、正しい i の対応で検証できる。
pub fn compute_individual_messages_with_indices(
    path_tokens: &[String],
    sw: &[u8; 32],
    counter: u64,
    indices: Option<&[u64]>,
) -> Result<Vec<[u8; 32]>, String> {
    if let Some(indices) = indices {
        if indices.len() != path_tokens.len() {
            return Err("indices length does not match path_tokens length".to_string());
        }
    }

    let mut msgs = Vec::with_capacity(path_tokens.len());
    for (k, path_token) in path_tokens.iter().enumerate() {
        let i = match indices {
            Some(indices) => indices[k],
            None => counter.checked_sub(k as u64).ok_or("invalid counter/k")?,
        };
        let ri = params::derive_ri(sw, i);
        let mi = params::compute_mi(path_token, &ri);
        msgs.push(params::biguint_to_bytes32(&mi));
    }
    Ok(msgs)
}

/// aggregate signature を検証する。
/// FSPVDsse では Cloud から返される検索結果の各エントリは同じ owner 鍵で署名される。
/// したがって集約署名は n 個の個別署名の和となり、標準の BLS aggregate_verify で検証する。
/// msgs[k] は追加順 i = counter - k に対応する個別メッセージ m_i のバイト列である。
pub fn verify_aggregate_signature(
    pk: &PublicKey,
    msgs: &[&[u8]],
    agg_sig_b64: &str,
) -> Result<(), String> {
    if msgs.is_empty() {
        return Err("no messages to verify".to_string());
    }

    let agg_sig_bytes = general_purpose::STANDARD
        .decode(agg_sig_b64)
        .map_err(|e| format!("base64 decode: {}", e))?;
    let sig =
        Signature::from_bytes(&agg_sig_bytes).map_err(|e| format!("signature parse: {:?}", e))?;

    let pks: Vec<&PublicKey> = std::iter::repeat(pk).take(msgs.len()).collect();
    let result = sig.aggregate_verify(false, msgs, &[], &pks, true);
    if result == blst::BLST_ERROR::BLST_SUCCESS {
        Ok(())
    } else {
        Err(format!("BLS aggregate verify failed: {:?}", result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verif::sign;
    use base64::{engine::general_purpose, Engine as _};
    use blst::min_pk::{AggregateSignature, PublicKey, SecretKey, Signature};
    use rand::Rng;

    /// テスト用に独立した BLS 鍵ペアを生成する。
    fn generate_test_keys() -> (SecretKey, PublicKey) {
        let mut ikm = [0u8; 32];
        rand::thread_rng().fill(&mut ikm);
        let sk = SecretKey::key_gen(&ikm, &[]).expect("key_gen failed");
        let pk = sk.sk_to_pk();
        (sk, pk)
    }

    /// 個別署名のリストを集約し、Base64 文字列にエンコードする。
    fn aggregate_to_b64(sigs: &[Signature]) -> String {
        let refs: Vec<&Signature> = sigs.iter().collect();
        let agg = AggregateSignature::aggregate(&refs, false).expect("aggregate failed");
        general_purpose::STANDARD.encode(agg.to_signature().to_bytes())
    }

    /// path_token を生成するヘルパー。n 個の異なる 32-byte hex 文字列を返す。
    fn generate_path_tokens(n: usize) -> Vec<String> {
        (0..n)
            .map(|idx| format!("{:064x}", idx + 1))
            .collect()
    }

    #[test]
    fn test_sign_and_verify_single() {
        let (sk, pk) = generate_test_keys();
        let sw = [1u8; 32];
        let tag_w = [2u8; 32];
        let path_token = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        let i = 1u64;

        let (pos, sigma_b64) = sign::sign_entry(&sk, path_token, &sw, &tag_w, i);
        assert_eq!(pos.len(), 32);
        assert!(!sigma_b64.is_empty());

        let path_tokens = vec![path_token.to_string()];
        let msgs = compute_individual_messages_with_indices(&path_tokens, &sw, 1, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &sigma_b64).is_ok());
    }

    #[test]
    fn test_verify_multiple_entries() {
        let (sk, pk) = generate_test_keys();
        let sw = [1u8; 32];
        let tag_w = [2u8; 32];
        let counter = 2u64;

        let path_tokens = generate_path_tokens(2);
        let mut sigs: Vec<Signature> = Vec::new();
        for (k, pt) in path_tokens.iter().enumerate() {
            let i = counter - k as u64;
            let (_, sigma_b64) = sign::sign_entry(&sk, pt, &sw, &tag_w, i);
            let sigma_bytes = general_purpose::STANDARD.decode(&sigma_b64).unwrap();
            sigs.push(Signature::from_bytes(&sigma_bytes).unwrap());
        }

        let agg_sig_b64 = aggregate_to_b64(&sigs);
        let msgs = compute_individual_messages_with_indices(&path_tokens, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &agg_sig_b64).is_ok());
    }

    #[test]
    fn test_verify_ten_entries() {
        let (sk, pk) = generate_test_keys();
        let sw = [3u8; 32];
        let tag_w = [4u8; 32];
        let counter = 10u64;

        let path_tokens = generate_path_tokens(10);
        let mut sigs: Vec<Signature> = Vec::new();
        for (k, pt) in path_tokens.iter().enumerate() {
            let i = counter - k as u64;
            let (_, sigma_b64) = sign::sign_entry(&sk, pt, &sw, &tag_w, i);
            let sigma_bytes = general_purpose::STANDARD.decode(&sigma_b64).unwrap();
            sigs.push(Signature::from_bytes(&sigma_bytes).unwrap());
        }

        let agg_sig_b64 = aggregate_to_b64(&sigs);
        let msgs = compute_individual_messages_with_indices(&path_tokens, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &agg_sig_b64).is_ok());
    }

    #[test]
    fn test_verify_reversed_order() {
        let (sk, pk) = generate_test_keys();
        let sw = [5u8; 32];
        let tag_w = [6u8; 32];
        let counter = 3u64;

        // 追加順序 (i=1,2,3) に対応する path_token を生成。
        let path_tokens = generate_path_tokens(counter as usize);
        let entries: Vec<(String, u64)> = path_tokens
            .iter()
            .enumerate()
            .map(|(k, pt)| (pt.clone(), (k + 1) as u64))
            .collect();

        let mut sigs: Vec<Signature> = Vec::new();
        for (pt, i) in &entries {
            let (_, sigma_b64) = sign::sign_entry(&sk, pt, &sw, &tag_w, *i);
            let sigma_bytes = general_purpose::STANDARD.decode(&sigma_b64).unwrap();
            sigs.push(Signature::from_bytes(&sigma_bytes).unwrap());
        }
        let agg_sig_b64 = aggregate_to_b64(&sigs);

        // 最新先頭の返却順（サーバーの標準動作）。
        let mut latest_first: Vec<(String, u64)> = entries.clone();
        latest_first.reverse();
        let ordered_tokens: Vec<String> = latest_first.iter().map(|(pt, _)| pt.clone()).collect();
        let ordered_indices: Vec<u64> = latest_first.iter().map(|(_, i)| *i).collect();
        let msgs = compute_individual_messages_with_indices(
            &ordered_tokens,
            &sw,
            counter,
            Some(&ordered_indices),
        )
        .unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &agg_sig_b64).is_ok());

        // 最古先頭（逆順）の返却順でも、indices が正しければ検証成功する。
        let reversed_tokens: Vec<String> = entries.iter().map(|(pt, _)| pt.clone()).collect();
        let reversed_indices: Vec<u64> = entries.iter().map(|(_, i)| *i).collect();
        let msgs = compute_individual_messages_with_indices(
            &reversed_tokens,
            &sw,
            counter,
            Some(&reversed_indices),
        )
        .unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &agg_sig_b64).is_ok());
    }

    #[test]
    fn test_verify_tampered_path_token_fails() {
        let (sk, pk) = generate_test_keys();
        let sw = [7u8; 32];
        let tag_w = [8u8; 32];
        let counter = 2u64;

        let path_tokens = generate_path_tokens(2);
        let mut sigs: Vec<Signature> = Vec::new();
        for (k, pt) in path_tokens.iter().enumerate() {
            let i = counter - k as u64;
            let (_, sigma_b64) = sign::sign_entry(&sk, pt, &sw, &tag_w, i);
            let sigma_bytes = general_purpose::STANDARD.decode(&sigma_b64).unwrap();
            sigs.push(Signature::from_bytes(&sigma_bytes).unwrap());
        }

        let agg_sig_b64 = aggregate_to_b64(&sigs);

        // 1件目の path_token を改変
        let mut tampered = path_tokens.clone();
        tampered[0] = format!("{:064x}", 0xffffu64);
        let msgs = compute_individual_messages_with_indices(&tampered, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &agg_sig_b64).is_err());
    }

    #[test]
    fn test_verify_tampered_aggregate_sig_fails() {
        let (sk, pk) = generate_test_keys();
        let sw = [9u8; 32];
        let tag_w = [10u8; 32];
        let counter = 1u64;

        let path_tokens = generate_path_tokens(1);
        let (_, sigma_b64) = sign::sign_entry(&sk, &path_tokens[0], &sw, &tag_w, counter);

        let mut tampered = sigma_b64.clone();
        tampered.pop();

        let msgs = compute_individual_messages_with_indices(&path_tokens, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &tampered).is_err());
    }

    #[test]
    fn test_verify_missing_entry_fails() {
        let (sk, pk) = generate_test_keys();
        let sw = [11u8; 32];
        let tag_w = [12u8; 32];
        let counter = 2u64;

        let path_tokens = generate_path_tokens(2);
        let mut sigs: Vec<Signature> = Vec::new();
        for (k, pt) in path_tokens.iter().enumerate() {
            let i = counter - k as u64;
            let (_, sigma_b64) = sign::sign_entry(&sk, pt, &sw, &tag_w, i);
            let sigma_bytes = general_purpose::STANDARD.decode(&sigma_b64).unwrap();
            sigs.push(Signature::from_bytes(&sigma_bytes).unwrap());
        }

        let agg_sig_b64 = aggregate_to_b64(&sigs);

        // 検索結果から1件削除（counter はそのまま）
        let missing = vec![path_tokens[0].clone()];
        let msgs = compute_individual_messages_with_indices(&missing, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &agg_sig_b64).is_err());
    }

    #[test]
    fn test_verify_foreign_keyword_fails() {
        let (sk, pk) = generate_test_keys();
        let sw = [13u8; 32];
        let tag_w = [14u8; 32];
        let counter = 2u64;

        let path_tokens = generate_path_tokens(2);
        let mut sigs: Vec<Signature> = Vec::new();
        for (k, pt) in path_tokens.iter().enumerate() {
            let i = counter - k as u64;
            let (_, sigma_b64) = sign::sign_entry(&sk, pt, &sw, &tag_w, i);
            let sigma_bytes = general_purpose::STANDARD.decode(&sigma_b64).unwrap();
            sigs.push(Signature::from_bytes(&sigma_bytes).unwrap());
        }

        let agg_sig_b64 = aggregate_to_b64(&sigs);

        // 別 keyword に対応する path_token に差し替え
        let mut foreign = path_tokens.clone();
        foreign[1] = format!("{:064x}", 0xdeadbeefu64);
        let msgs = compute_individual_messages_with_indices(&foreign, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, &agg_sig_b64).is_err());
    }

    #[test]
    fn test_verify_signature_table_missing() {
        // 署名テーブルが欠落している状況をシミュレートする。
        // Cloud は aggregate signature を返せない（空文字列）ため、
        // Client は空の aggregate signature を受け取り検証に失敗する。
        let (_, pk) = generate_test_keys();
        let sw = [15u8; 32];
        let counter = 2u64;
        let path_tokens = generate_path_tokens(2);

        let msgs = compute_individual_messages_with_indices(&path_tokens, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&pk, &msg_refs, "").is_err());
    }

    #[test]
    fn test_verify_empty_result() {
        // Cloud が空の検索結果を返した場合、集約メッセージは 0 となる。
        let (_, _pk) = generate_test_keys();
        let sw = [16u8; 32];
        let m = compute_m(&[], &sw, 0).unwrap();
        assert_eq!(m, [0u8; 32]);

        // 空結果に対しては集約署名が存在しないため、呼び出し側で検証をスキップする。
    }

    #[test]
    fn test_verify_after_key_reload() {
        // プロセス再起動後も鍵ファイルから同じ鍵が読み込まれ、検証が継続できることを確認。
        let (sk, pk) = generate_test_keys();
        let sw = [17u8; 32];
        let tag_w = [18u8; 32];
        let counter = 3u64;

        let path_tokens = generate_path_tokens(3);
        let mut sigs: Vec<Signature> = Vec::new();
        for (k, pt) in path_tokens.iter().enumerate() {
            let i = counter - k as u64;
            let (_, sigma_b64) = sign::sign_entry(&sk, pt, &sw, &tag_w, i);
            let sigma_bytes = general_purpose::STANDARD.decode(&sigma_b64).unwrap();
            sigs.push(Signature::from_bytes(&sigma_bytes).unwrap());
        }

        let agg_sig_b64 = aggregate_to_b64(&sigs);

        // 同じ秘密鍵をシリアライズしてから再読み込み（再起動をシミュレート）
        let ikm = sk.serialize();
        let reloaded_sk = SecretKey::from_bytes(&ikm).expect("from_bytes failed");
        let reloaded_pk = reloaded_sk.sk_to_pk();
        assert_eq!(pk.serialize(), reloaded_pk.serialize());

        let msgs = compute_individual_messages_with_indices(&path_tokens, &sw, counter, None).unwrap();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        assert!(verify_aggregate_signature(&reloaded_pk, &msg_refs, &agg_sig_b64).is_ok());
    }
}
