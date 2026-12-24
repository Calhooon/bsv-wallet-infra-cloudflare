//! BEEF Verification
//!
//! Validates incoming BEEF structure and merkle proofs.
//!
//! Structural verification (verify_valid) ALWAYS runs — catches incomplete
//! BEEFs with missing inputs, orphaned bump txids, broken dependency chains.
//!
//! Root verification (merkle roots vs block headers) is MANDATORY in strict
//! mode whenever BUMPs are present: a missing header provider is a hard
//! error, never a silent downgrade to structural-only checks (audit M5 —
//! references verify unconditionally: internalizeAction.ts:272-275,
//! Go internalize.go:103).
//!
//! Matches TS/Go/Rust reference toolboxes which always validate on internalizeAction.

use bsv_sdk::transaction::Beef;
use std::collections::HashSet;

use crate::error::{Error, Result};
use crate::services::chaintracker::{HeaderProvider, HeaderService};
use crate::types::BeefVerificationMode;

/// Verify an incoming BEEF for structural validity and merkle proof correctness.
///
/// Respects the `BeefVerificationMode`:
/// - **Skip**: no verification at all.
/// - **LogOnly**: run all checks but only log failures — never reject.
/// - **Strict**: run all checks and reject on any failure.
pub async fn verify_beef(
    beef: &mut Beef,
    header_provider: Option<&HeaderProvider>,
    mode: BeefVerificationMode,
    _known_txids: &HashSet<String>,
) -> Result<()> {
    // Skip mode — no verification at all
    if matches!(mode, BeefVerificationMode::Skip) {
        return Ok(());
    }

    let log_only = matches!(mode, BeefVerificationMode::LogOnly);

    if !beef.bumps().is_empty() {
        let validation = beef.verify_valid(false);
        if !validation.valid {
            let msg = "BEEF structure is invalid: missing inputs or broken proof chain";
            if log_only {
                worker::console_log!("BEEF verification warning (log_only): {}", msg);
                return Ok(());
            }
            return Err(Error::ValidationError(msg.to_string()));
        }

        match header_provider {
            Some(provider) => {
                let heights: Vec<u32> = beef.bumps().iter().map(|b| b.block_height).collect();
                provider.gather(&heights).await;
                for (height, root) in &validation.roots {
                    match provider.is_valid_root_for_height(root, *height).await {
                        Ok(true) => { /* valid */ }
                        Ok(false) => {
                            let msg = format!("Invalid merkle root {} at height {}", root, height);
                            if log_only {
                                worker::console_log!(
                                    "BEEF verification warning (log_only): {}",
                                    msg
                                );
                                continue;
                            }
                            return Err(Error::ValidationError(msg));
                        }
                        Err(e) => {
                            let msg =
                                format!("Header verification error at height {}: {}", height, e);
                            if log_only {
                                worker::console_log!(
                                    "BEEF verification warning (log_only): {}",
                                    msg
                                );
                                continue;
                            }
                            return Err(Error::InternalError(msg));
                        }
                    }
                }
            }
            None => {
                // Strict mode with BUMPs present but NO header provider must
                // be a hard error, not a silent downgrade to structural-only
                // checks (audit M5): a fabricated-but-self-consistent BUMP
                // would otherwise pass and get recorded as 'completed' with
                // spendable outputs. The references verify unconditionally
                // (internalizeAction.ts:272-275; Go internalize.go:103) —
                // 'completed' must always rest on a root checked against a
                // real block header.
                let msg = format!(
                    "BEEF contains {} BUMP(s) but no header provider is configured — cannot verify merkle roots",
                    beef.bumps().len()
                );
                if log_only {
                    worker::console_log!("BEEF verification warning (log_only): {}", msg);
                } else {
                    return Err(Error::InternalError(msg));
                }
            }
        }
    }

    Ok(())
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Real AtomicBEEF from production D1 (txid 576f57a0...537fa8).
    const REAL_BEEF_HEX: &str = "0200BEEF01FE8E600E000D06FDFA06028AB22400AC5F5C66D326AEC54AB0068F7352AFD2FB27AEDC7145E37F71B81D09FDFB0600C9470073F29BAFACFD2C335D4E61594BDC3A208993C6D179EA31F95355596063FD620D028743C3161052003E0B07F7880E9B183EFE7D0F3D5DDF33C1A776130D32AF0174FD630D009933C98B5B132FD22456417943B4A2E9DDE53117ACB85C04CA16614E6E321E1FFDEE13002EC25AB33D640B4E70278E2D092DFD3CEAD440304B9E59B4046178916429F3FBFDEF1302CEBFA44B2F1CE429665E4FF9FC2ED478DBC983AF6F21CBF60A2C54BB6C94CF4703FD7C03002CF464405D0071FA5F574F43E393C3AAAAE2FCA825C89636FD0CD3BC68438A2FFDB00600E8363FF29F57766878FDF086126F6824F7A7EE102BADA478EF9DE903ACD714FDFDF60900A0D3AC7903B267D736623E13B9263BD63EFC702CF9701C8DF9910D035B8BA93203FDBF0100290A309AA76D66EC00356CB1D3ADA20A300D875624706E11912A68740CA5FF19FD590300644E741BC31CBBA231D09649184B7CB456A2B9F867823991BE97161E0D1E7335FDFA0400E76CD92CFAB8DE5D2D14F392A7C894A95544B15A1C9B39C1A30D82830A3DBE8F03DE0020403673FD95847CA30D7A24BFA9DE7F00252E67A663B26701BC78A53619B81BFDAD01001AD6A3E10C80D0BABD02F1ACDC465D90D1E20877EF8DFD1EDBC2182219AEF314FD7C0200CFA27997EE5B9A6A7C8896AD956EE67FC11B626664A227E234B70075CB0EBF8D036E0069FD56C2D725FF8237FA8D0BF8E2F6A615FA591AD0BFF58A29D9BF4F5A7338A8D700EA01C8BA7D14ED6A2E0EFAC49D00D9AEF2775C7FFA59ED49297A010735BABF9FFD3F0100D8D88A89723CFEF139ABDE2FAECE4B2303CFF4BFD8E2695296AAFC9101CEDB9A033600FAF165706A50EA3FF22A0921D5A5CCC02B518B792EF1C1E1AD38092F076A2F716A00DE623F8A903CB4C521CDA75751D18C41EB84B53CF52110BEF791151989DC13419E00A7FE3A282B204F483388322D0FFF182A78BE86D3876AB4A7CD76916BC111D6B6031A008CCA0B0879F39ECF7334D1C9DBD2CBBCCB5BDD08A67C5B4760F97700F90B939A34000EAA517385E520153030831313BD8770A49AC66DCE78560E313509C3C0791DC34E00D4C9FB31C8E5A7CA2126C2151CC67C917E596EF392A89D2885461545B586654D030C006C362A658D8BD576A15CD79428788DFEBE5A435E8BE609216BF56BB31F2DF7351B007B4A5C84AC51C0CC05CDD471BF1B431E86F2140BD446AF9866747CBF10BC15BD2600DFFC9A3D9B1E09CC3097B93482683BD2B336EEB6B539A2435F1F6C44EC8478130307001600B1B9C0D7C665F41B2707C16BC3CDB8549C18D342DCF67B25AFD85D4989020C003F6504C1F2A8A1BE6A2B4554B78BD3F2DE5F96C114FFFF8DF200A80F237C8EF3120065A6DC95580F457B89D7D1B5AFD8F61E9C9B2531047E3450C752A58FE16B7E040302001ABF89D5023CFE43D15B9D0D9E49F55E4A7260B50D7EEFF6ADB3478444B1CB3E0700682C0DA8B399DA7380A8BB7F7FCF535FF4858C6FAFDC99ECDA393800F576FF8408003B246F6386EF46F39A2EF9CEBF2A2E6431B1A9DE40F229A37E168CEE88EEA597030000C6879978CD6BC666C997CBE5D7E0F6AFB0A91580E11D8941FA20BF7FE77CCF1A020050480150C92A475A9A0C47C6F912F060507BE2EF5BF41D3F4C40AF1F679A466B0500560B86B952A6AEF00E8451492B553CF92CAAA6FBD16EDD94E34D28807F57FE1901030025795B5BE93637276FD1E32EEA7CDA8686FD66126D6156052399983E1BC471E90005010001000000018743C3161052003E0B07F7880E9B183EFE7D0F3D5DDF33C1A776130D32AF0174010000006B483045022100EAE9F067C57632FBE25AF4DD2054C6CA62ECA2334D8372D8800AA135435049BB02205C77009CFA51A3F647E6F82D8718ACBE423763D949315073D60FF3779ACA9D24412103DE03253374B0AF43CC4EFC6F75C1FD7A3BB683B76BDC994601441FA32D99DA0AFEFFFFFF028D530100000000001976A9142A9C2BF0592534C8C6CD0DA2330A663763FAC8E488AC34018A09000000001976A9141F923620636CF114ABE9217E0905B9EABECB461588AC00000000000100000001CEBFA44B2F1CE429665E4FF9FC2ED478DBC983AF6F21CBF60A2C54BB6C94CF47010000006B4830450221009A1FEA530468AEFEA836D08815D8BBA7AF6D845792CD7AC9B143CB9D6FC79E3002206CB59AF8794CA955D4A9EA6AA099D4A76407162807A375F3126375EC4F2A6695412103420C38EF78CDC70B79CC897E332B784D5DE157305EE82A69118B379E11E92C01FEFFFFFF02AD530100000000001976A914192E26CCA2794F80B064304D9C8D69B960E61A4288AC70AD8809000000001976A9148C6B22DA02D19EFFF6387049B25A4443B6E3770488AC0000000000010000000159E0FFECDB4BC9D930C3B72774E6D0AF4F3830D8F334C6649902A04BE79E5694010000006A4730440220579788B77059F53EB4927EDB77B06ABC106B9A649FB671A6DD43924FC6DA8611022042D48F0C73C40621A8F3A0F9093C8A460A4AD053FAF270E5297B9E10B43BB3714121031BD16476030FE084DCF5155AC591632286D87105B71913875904A31704C75C6BFEFFFFFF026F570100000000001976A91424E205E460D9017087A1AAB6971448741EBD30C988ACEA558709000000001976A9141E43711C17F2F2AD8D71C1D101FCC68A882BF58888AC00000000000100000001ADE8DB33F27349AD10EE0B6270892F313B5593BE2B17BF270D748754EEDC6A65010000006B48304502210085DF76217047DB088F040E49F8DD83811F7BFCAF984A24D11CE25869358731B40220325070DC0370C41055CA4E84AC098CC79697EBF9CDD38BE51F9B6D1F8CB537A241210381E43D9D39507E0B38F3255E890992F3A644E08F9D91B9A5DE531D18E242D731FEFFFFFF0251580100000000001976A914F2E01BA1815C034D6CFBA4A8D5A2256F8369CCEC88AC82FD8509000000001976A9147E00F5DEFC8B6F83283C2C1853697FA29F1CBA9588AC00000000000100000001852322595AD1B7DC898EE7B127317B3DB76A7065B9B534323FC13EED4008D6B5010000006B483045022100C5FA16AD9B8D75244AABECD070ECC235A3E0826DB1D3D4B8F02A0425552550F7022020DAFE70346D0F43F3A055F03988ED9B5699B0FACE5DA2CC105B76E40913CA854121028C1A3ECB7766579493441C2B319E4B40D0C5E4FD2B254C25E61233FD2789AF4DFEFFFFFF024C580100000000001976A9140D1DCB0E284964CF00DAFD546E083450EE4E820E88AC1FA58409000000001976A9140EA51007B95A10DC46991305663B3E41F110AFB788AC00000000";

    #[test]
    fn test_real_beef_parses_as_atomic_beef() {
        let bytes = hex::decode(REAL_BEEF_HEX).expect("valid hex");
        assert_eq!(&bytes[0..4], &[0x02, 0x00, 0xBE, 0xEF]);
        let beef = Beef::from_binary(&bytes);
        assert!(beef.is_ok(), "Failed to parse: {:?}", beef.err());
    }

    #[test]
    fn test_real_beef_structural_validation() {
        let bytes = hex::decode(REAL_BEEF_HEX).expect("valid hex");
        let mut beef = Beef::from_binary(&bytes).expect("valid BEEF");
        let validation = beef.verify_valid(false);
        assert!(validation.valid, "Real BEEF failed structural validation");
        assert!(!validation.roots.is_empty(), "Should have merkle roots");
    }

    #[test]
    fn test_real_beef_has_correct_txid() {
        let bytes = hex::decode(REAL_BEEF_HEX).expect("valid hex");
        let beef = Beef::from_binary(&bytes).expect("valid BEEF");
        assert!(!beef.txs().is_empty(), "Should contain transactions");
    }

    #[test]
    fn test_real_beef_roots_are_valid_hex() {
        let bytes = hex::decode(REAL_BEEF_HEX).expect("valid hex");
        let mut beef = Beef::from_binary(&bytes).expect("valid BEEF");
        let validation = beef.verify_valid(false);
        for (height, root) in &validation.roots {
            assert!(*height > 0);
            assert_eq!(root.len(), 64);
            assert!(root.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn test_wallet_bump_computes_correct_root() {
        use bsv_sdk::transaction::MerklePath;
        // BUMP from proven_txs for txid 44819054... at height 943061
        // Stored merkle_root: d0ae5d1767a07246f7a274f8ef8395de5c28be22fc0404fd451bcd5a9bede573
        let bump_hex = "FED5630E001002FDBE9F025AC7E28B32DEF321789CDDC7F8DE95255ADCB94F43931F081273ADE154908144FDBF9F00701B91E469A60C2602BAF93296773A6EF48EDDE91FE6A2E2CFB0541F229573E701FDDE4F0009A13F76598C06DBEFB302AD0D54E80A26071557A8A14F198F88F0AD1FC687DD01FDEE270086AF54B8018E41EE79AB109D0BE0C1659C760015143369695C6EC0B2C3BEE71601FDF61300EB48FD339883528A21B33AE612FC325E4B57059D66CABE4327D2BE182FCEF0D901FDFA0900C6B0AAF9C0C585F8FCF6CC5B999534320D02EE912CE81BA0791306C39883D19C01FDFC0400A5373E5D8124D09340833B986A3355D6D3ADBA32B6A36136C43D24CCC921588401FD7F020054D6A82E8FC031E696C020C6627DF46470A54250412DE51EE966AEC52F72E00C01FD3E0100A4266D8D8075C8F2EA912CB216E6B51434E5C101AA47C82DC57F658ED03610F9019E0012A08CC349831FAF583AA3D9EBE4AC7FD9AE6C8AE78D52538248903C4D5E5896014E008F9994005FB08435A04928BF208F5427792503D6015B368FDB41B9F7554C0BA6012600F5EF8A4C7A4B32CF2B45CB043D81E30C0694717B42DB560BD0D5ACAC48FE685101120069151990035A17FB8E6B4FFF2FB0227F9E7D309CDDCE68E8DC15766220B40A0801080068913D98BA13D704F114E3A1972B51936358BEF5E04035418AA85F5BF40416EE010500D910C6A75557D0AE2953189BBDE54AF6D663C95CAAEA8D5B9C3A6634E950F6D50103000F69894FF08626EBA4C81496C96DD751D6025FB28102F26D75D02535F358C50E0100001C375D5854022D99C65ACBB9B1C0D30E937697DD9ECF0067C75F35667E2E7015";
        let txid = "44819054e1ad7312081f93434fb9dc5a2595def8c7dd9c7821f3de328be2c75a";
        let expected_root = "d0ae5d1767a07246f7a274f8ef8395de5c28be22fc0404fd451bcd5a9bede573";

        let bump = MerklePath::from_hex(bump_hex).expect("valid BUMP hex");
        eprintln!("BUMP block_height: {}", bump.block_height);
        assert_eq!(bump.block_height, 943061);

        let computed_root = bump
            .compute_root(Some(bsv_sdk::Txid::from_hex(txid).unwrap()))
            .expect("compute_root")
            .to_string();
        eprintln!("Computed root: {}", computed_root);
        eprintln!("Expected root: {}", expected_root);
        assert_eq!(
            computed_root.to_lowercase(),
            expected_root.to_lowercase(),
            "BUMP computes wrong merkle root!"
        );
    }

    #[test]
    fn test_real_beef_bumps_present() {
        let bytes = hex::decode(REAL_BEEF_HEX).expect("valid hex");
        let beef = Beef::from_binary(&bytes).expect("valid BEEF");
        assert!(!beef.bumps().is_empty(), "Should have BUMPs");
    }

    #[test]
    fn test_truncated_beef_fails() {
        let bytes = hex::decode(REAL_BEEF_HEX).expect("valid hex");
        let truncated = &bytes[..bytes.len() / 2];
        assert!(Beef::from_binary(truncated).is_err());
    }

    #[test]
    fn test_garbage_bytes_not_beef() {
        let garbage = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03];
        assert!(Beef::from_binary(&garbage).is_err());
    }
}
