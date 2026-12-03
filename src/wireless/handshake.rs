use crate::types::MacAddress;

#[derive(Debug, Clone)]
pub struct WpaHandshakeEvent {
    pub bssid: MacAddress,
    pub station: MacAddress,
    pub message_num: u8, // 1, 2, 3, or 4
    pub has_pmkid: bool,
    pub pmkid: Option<[u8; 16]>,
}

/// Checks if an LLC/SNAP packet is EAPOL (802.1X Authentication)
pub fn is_eapol_frame(payload: &[u8]) -> bool {
    // Look for EtherType 0x888E in LLC/SNAP header or raw Ethernet
    let eapol_ethertype = [0x88, 0x8e];
    payload.windows(2).any(|w| w == eapol_ethertype)
}

/// Inspects an EAPOL-Key packet to determine handshake message number and PMKID
pub fn inspect_eapol_key(
    payload: &[u8],
    bssid: MacAddress,
    station: MacAddress,
) -> Option<WpaHandshakeEvent> {
    let eapol_ethertype = [0x88, 0x8e];
    let pos = payload.windows(2).position(|w| w == eapol_ethertype)?;
    let eapol_body = &payload[pos + 2..];

    if eapol_body.len() < 99 {
        return None;
    }

    // EAPOL Version (1 byte: 1 or 2), Type (1 byte: 3 = Key)
    if (eapol_body[0] != 1 && eapol_body[0] != 2) || eapol_body[1] != 3 {
        return None;
    }

    // Descriptor Type (1 byte: 2 = IEEE 802.11 / RSN Key Descriptor, 254 = WPA)
    let descriptor_type = eapol_body[4];
    if descriptor_type != 2 && descriptor_type != 254 {
        return None;
    }

    // Key Information field (2 bytes big-endian)
    let key_info = u16::from_be_bytes([eapol_body[5], eapol_body[6]]);
    let is_pairwise = (key_info & (1 << 3)) != 0;
    let is_install = (key_info & (1 << 6)) != 0;
    let is_ack = (key_info & (1 << 7)) != 0;
    let is_mic = (key_info & (1 << 8)) != 0;
    // Secure bit: set in message 4, clear in message 2. Without it the msg2
    // branch matched first and every message 4 was misreported as message 2.
    let is_secure = (key_info & (1 << 9)) != 0;

    let message_num = if is_pairwise && is_ack && !is_mic && !is_install {
        1 // Message 1 (AP -> Station)
    } else if is_pairwise && is_ack && is_mic && is_install {
        3 // Message 3 (AP -> Station)
    } else if is_pairwise && !is_ack && is_mic && is_secure {
        4 // Message 4 (Station -> AP)
    } else if is_pairwise && !is_ack && is_mic && !is_install {
        2 // Message 2 (Station -> AP)
    } else {
        0
    };

    // Parse Key Data KDEs (bytes 97..99 = Key Data Length, followed by Key Data)
    // RSN PMKID KDE: Element ID 0xDD, Length >= 20, OUI 00-0F-AC, DataType 04, 16-byte PMKID
    let mut pmkid = None;
    let key_data_len = u16::from_be_bytes([eapol_body[97], eapol_body[98]]) as usize;
    let key_data_end = 99usize.saturating_add(key_data_len).min(eapol_body.len());
    let key_data = &eapol_body[99..key_data_end];
    let mut offset = 0usize;
    while offset + 2 <= key_data.len() {
        let elem_id = key_data[offset];
        let elem_len = key_data[offset + 1] as usize;
        if elem_len == 0 || offset + 2 + elem_len > key_data.len() {
            break;
        }
        if elem_id == 0xdd && elem_len >= 20 {
            let kde = &key_data[offset + 2..offset + 2 + elem_len];
            if kde[0..4] == [0x00, 0x0f, 0xac, 0x04] {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&kde[4..20]);
                pmkid = Some(bytes);
                break;
            }
        }
        offset += 2 + elem_len;
    }

    let has_pmkid = pmkid.is_some();

    Some(WpaHandshakeEvent {
        bssid,
        station,
        message_num,
        has_pmkid,
        pmkid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inspect_eapol_key_msg4_and_kde_pmkid() {
        let bssid = MacAddress([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        let station = MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

        // Message 4: pairwise (bit 3) + mic (bit 8) + secure (bit 9), !ack, !install
        let mut msg4 = vec![0u8; 2 + 99];
        msg4[0] = 0x88;
        msg4[1] = 0x8e;
        msg4[2] = 0x02; // EAPOL v2
        msg4[3] = 0x03; // Key
        msg4[6] = 0x02; // Descriptor type 2 (RSN)
        let ki_msg4: u16 = (1 << 3) | (1 << 8) | (1 << 9);
        msg4[7..9].copy_from_slice(&ki_msg4.to_be_bytes());
        let ev4 = inspect_eapol_key(&msg4, bssid, station).expect("Should parse msg4");
        assert_eq!(ev4.message_num, 4);
        assert!(!ev4.has_pmkid);

        // Message 1 with RSN PMKID KDE (Key Data Len = 22: 0xdd, len=20, OUI 00:0f:ac:04, 16-byte PMKID)
        let mut msg1 = vec![0u8; 2 + 99 + 22];
        msg1[0] = 0x88;
        msg1[1] = 0x8e;
        msg1[2] = 0x02;
        msg1[3] = 0x03;
        msg1[6] = 0x02;
        let ki_msg1: u16 = (1 << 3) | (1 << 7); // pairwise + ack
        msg1[7..9].copy_from_slice(&ki_msg1.to_be_bytes());
        msg1[99..101].copy_from_slice(&22u16.to_be_bytes());
        msg1[101] = 0xdd;
        msg1[102] = 20;
        msg1[103..107].copy_from_slice(&[0x00, 0x0f, 0xac, 0x04]);
        msg1[107..123].copy_from_slice(&[0x42; 16]);
        let ev1 = inspect_eapol_key(&msg1, bssid, station).expect("Should parse msg1");
        assert_eq!(ev1.message_num, 1);
        assert!(ev1.has_pmkid);
        assert_eq!(ev1.pmkid, Some([0x42; 16]));
    }
}
