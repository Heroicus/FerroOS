// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit tests for `zte-wlan-caldata`:
//! RFC 1950/1951 zlib inflate (stored/fixed/dynamic), JFFS2 CRC32 & extraction
//! (NONE/ZERO/RTIME/ZLIB + obsolete/corrupt node filtering), raw EEPROM sizing,
//! TAGH0201 MAC parsing, placeholder MAC derivation, and CLI atomic writes.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use zte_hw_utils::caldata::eeprom::{
    apply_paramtag_wifi_macs, compute_raw_eeprom_len, derive_la_mac, eeprom_has_factory_macs,
    eeprom_mac_is_placeholder, is_factory_mac, is_mtk_eeprom_magic, maybe_patch_placeholder_mac,
    parse_sysfs_mac, parse_tagh0201_mac, parse_tagh0201_wifi_macs, MT7916_STD_30K_SIZE,
    MT7916_STD_A0K_SIZE, MT_EE_MAC_ADDR, MT_EE_MAC_ADDR2,
};
use zte_hw_utils::caldata::jffs2::{
    extract_jffs2_file, jffs2_crc32, jffs2_rtime_decompress, JFFS2_COMPR_NONE, JFFS2_COMPR_RTIME,
    JFFS2_COMPR_ZERO, JFFS2_COMPR_ZLIB, JFFS2_MAGIC_BITMASK, JFFS2_NODETYPE_DIRENT,
    JFFS2_NODETYPE_INODE,
};
use zte_hw_utils::caldata::zlib::{adler32, decompress_zlib, ZlibError};
use zte_hw_utils::caldata::{
    cmd_hotplug_fw, cmd_preinit_with_guards, extract_caldata_from_buffer,
    extract_caldata_from_buffer_with_paramtag, main_zte_wlan_caldata, parse_args, parse_cmd,
    ArgError, CaldataCmd, ExtractKind, MT7993_FW_17N3, MT7993_FW_17N6,
};

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 2, 0);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn expected_dynamic_eeprom_4k() -> Vec<u8> {
    let mut p = vec![0u8; 4096];
    p[0] = 0x16;
    p[1] = 0x79;
    p[4..10].copy_from_slice(&[0x00, 0x0c, 0x43, 0x26, 0x60, 0x00]);
    p[10..16].copy_from_slice(&[0xff; 6]);
    for i in 16..4096 {
        p[i] = if i % 16 == 0 {
            (i / 16) as u8
        } else if i % 3 == 0 {
            0x5a
        } else if i % 5 == 0 {
            0xa5
        } else {
            0x00
        };
    }
    p
}

// Real Python zlib.compress(expected_dynamic_eeprom_4k(), 9) -> DEFLATE dynamic Huffman (btype=2)
const ZLIB_DYNAMIC_EEPROM_HEX: &str = "\
78da5dcf67188e551cc0e1636445c9162a64ef915914129959f16667cfac50c9\
cc8e0a9559e8b58baccade2a237b656616321a2aa42bdf9efbf970aeeb779df3\
9cf3bf33f40f21a4ac9cbb65b877ff4b1062211e0b21160fffaf21613443a268\
c61247333c10cd789268c6924633248b66481ecd588a68c61f8c664819cd58aa\
688687a2191e8e662c35de47f0a6c19b166f3abce9f166c09b116f26bc99f13e\
8a370bdeac78b3e17d0cefe3789fc09b1d6f0ebc39f13e893717dedc78f3e0cd\
8b371fdefc780be02d88b710dec2788be02d8ab718dee2784be02d89f729bca5\
f096c65b066f59bce5f096c7fb34de67f056c05b11efb3789fc35b096f65bc55\
f03e8fb72ade17f056c35b1def8b786be0ad89b716deda78ebe0ad8bf725bcf5\
f0d6c7db006f43bc8df0be8cb731de2678cd57d86dcae166fcdb9cab5a70734b\
1e6ac5bbad19e355a66ac3906d99b91d84f6883a00ec88b713dece78bbe0ed8a\
b71bdeee785fc3db036f4fbcbdf0f6c6db07efeb78fbe2ed87b73fde37f0be89\
f72dbc03f0be8d7720de417807e31d827728de6178dfc13b1cef08bc23f18ec2\
3b1aef18bc63f1be8b771cdef178dfc3fb3ede0ff04ec03b11ef24bc1fe2fd08\
efc77827e39d82772ade6978a7e39d81f713bc9fe29d897716ded9783fc31bc7\
3b07ef5cbcf3f0cec7bb00ef42bc8bf07e8ef70bbc8bf12ec1fb25dea57897e1\
5d8e7705de9578bfc2fb35de6ff0aec2bb1aef1abc6bf1aec3bb1eef06bc1bf1\
6ec2bb19ef16bc5bf16ec3bb1defb778bfc3fb3dde1d7877e2dd857737de1ff0\
eec1bb17ef3ebcfbf11ec07b10ef21bc87f11ec17b14ef31bc3fe23d8ef704de\
93784fe13d8df70cde9ff09ec57b0eef79bc17f05ec47b09efcf787fc17b19ef\
15bc57f1fe8af71adeeb786fe0bd89f737bcbfe3fd03ef9f786fe1fd0befdf78\
ffc17b1bef1dbc77f1fe8bf71edeff0039199000";

fn push_jffs2_dirent(img: &mut Vec<u8>, version: u32, ino: u32, name: &str) {
    let nb = name.as_bytes();
    let totlen = (40 + nb.len()) as u32;
    let mut node = vec![0u8; totlen as usize];
    node[0..2].copy_from_slice(&JFFS2_MAGIC_BITMASK.to_le_bytes());
    node[2..4].copy_from_slice(&JFFS2_NODETYPE_DIRENT.to_le_bytes());
    node[4..8].copy_from_slice(&totlen.to_le_bytes());
    let hdr_crc = jffs2_crc32(&node[0..8]);
    node[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
    node[12..16].copy_from_slice(&1u32.to_le_bytes()); // pino = root (1)
    node[16..20].copy_from_slice(&version.to_le_bytes());
    node[20..24].copy_from_slice(&ino.to_le_bytes());
    node[28] = nb.len() as u8;
    node[29] = 8; // DT_REG
    let node_crc = jffs2_crc32(&node[0..32]);
    let name_crc = jffs2_crc32(nb);
    node[32..36].copy_from_slice(&node_crc.to_le_bytes());
    node[36..40].copy_from_slice(&name_crc.to_le_bytes());
    node[40..].copy_from_slice(nb);

    img.extend_from_slice(&node);
    while img.len() % 4 != 0 {
        img.push(0xff);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_jffs2_inode(
    img: &mut Vec<u8>,
    ino: u32,
    version: u32,
    isize: u32,
    offset: u32,
    dsize: u32,
    compr: u8,
    payload: &[u8],
) {
    let csize = payload.len() as u32;
    let totlen = 68 + csize;
    let mut node = vec![0u8; totlen as usize];
    node[0..2].copy_from_slice(&JFFS2_MAGIC_BITMASK.to_le_bytes());
    node[2..4].copy_from_slice(&JFFS2_NODETYPE_INODE.to_le_bytes());
    node[4..8].copy_from_slice(&totlen.to_le_bytes());
    let hdr_crc = jffs2_crc32(&node[0..8]);
    node[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
    node[12..16].copy_from_slice(&ino.to_le_bytes());
    node[16..20].copy_from_slice(&version.to_le_bytes());
    node[28..32].copy_from_slice(&isize.to_le_bytes());
    node[44..48].copy_from_slice(&offset.to_le_bytes());
    node[48..52].copy_from_slice(&csize.to_le_bytes());
    node[52..56].copy_from_slice(&dsize.to_le_bytes());
    node[56] = compr;
    let data_crc = if csize > 0 { jffs2_crc32(payload) } else { 0 };
    let node_crc = jffs2_crc32(&node[0..60]);
    node[60..64].copy_from_slice(&data_crc.to_le_bytes());
    node[64..68].copy_from_slice(&node_crc.to_le_bytes());
    node[68..].copy_from_slice(payload);

    img.extend_from_slice(&node);
    while img.len() % 4 != 0 {
        img.push(0xff);
    }
}

#[test]
fn test_zlib_stored_fixed_dynamic_and_errors() {
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);

    // 1. Stored block (btype=0)
    let stored: &[u8] = &[
        120, 1, 1, 36, 0, 219, 255, 72, 101, 108, 108, 111, 32, 74, 70, 70, 83, 50, 32, 115, 116,
        111, 114, 101, 100, 32, 98, 108, 111, 99, 107, 32, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
        33, 214, 53, 10, 154,
    ];
    assert_eq!(
        decompress_zlib(stored, 1024).unwrap(),
        b"Hello JFFS2 stored block 0123456789!"
    );

    // 2. Fixed Huffman block (btype=1)
    let fixed: &[u8] = &[
        120, 156, 243, 13, 49, 183, 52, 52, 139, 119, 118, 244, 113, 113, 12, 113, 140, 119, 243,
        140, 112, 117, 137, 247, 8, 117, 115, 243, 117, 244, 139, 15, 113, 13, 14, 137, 119, 4, 1,
        39, 16, 112, 6, 1, 0, 91, 101, 13, 209,
    ];
    assert_eq!(
        decompress_zlib(fixed, 1024).unwrap(),
        b"MT7916_CALDATA_FIXED_HUFFMAN_TEST_AAAAABBBBBCCCCC"
    );

    // 3. Dynamic Huffman block (btype=2) -> 4096B EEPROM
    let dyn_z = decode_hex(ZLIB_DYNAMIC_EEPROM_HEX);
    let dyn_out = decompress_zlib(&dyn_z, 4096).expect("dynamic Huffman inflate");
    assert_eq!(dyn_out, expected_dynamic_eeprom_4k());

    // Error cases
    assert_eq!(decompress_zlib(&[0x78], 16), Err(ZlibError::Truncated));
    assert_eq!(
        decompress_zlib(&[0x78, 0x9d, 0, 0, 0, 0], 16),
        Err(ZlibError::BadHeader)
    );
    let mut bad_cksum = fixed.to_vec();
    *bad_cksum.last_mut().unwrap() ^= 0xff;
    assert_eq!(decompress_zlib(&bad_cksum, 1024), Err(ZlibError::BadChecksum));
    assert_eq!(decompress_zlib(&dyn_z, 100), Err(ZlibError::OutputOverflow));
}

#[test]
fn test_jffs2_rtime_and_multifragment_extraction() {
    // RTIME with overlapping run: 'A', repeat 0 (pos['A']=1), 'A', repeat 5 -> "AAAAAAA"
    let rtime_in = [b'A', 0, b'A', 5, b'B', 0];
    let rtime_out = jffs2_rtime_decompress(&rtime_in, 8).unwrap();
    assert_eq!(rtime_out, b"AAAAAAAB");

    // Build JFFS2 image containing:
    // - obsolete dirent v1 pointing to ino 2 (wrong data)
    // - active dirent v2 pointing to ino 3 ("caldata")
    // - corrupt inode for ino 3 (bad data_crc -> must be skipped!)
    // - ZLIB compressed 4096B fragment (version 1)
    // - NONE override fragment at offset 0x800 (version 2)
    // - ZERO override fragment at offset 0x900..0x940 (version 3)
    // - RTIME override fragment at offset 0x940..0x948 (version 4)
    let mut img = vec![0xffu8; 64]; // leading erased flash garbage
    push_jffs2_dirent(&mut img, 1, 2, "caldata");
    push_jffs2_dirent(&mut img, 2, 3, "caldata");

    let dyn_z = decode_hex(ZLIB_DYNAMIC_EEPROM_HEX);
    push_jffs2_inode(&mut img, 3, 1, 4096, 0, 4096, JFFS2_COMPR_ZLIB, &dyn_z);

    // Corrupt fragment (flip payload byte after CRC calculation)
    let corrupt_start = img.len();
    push_jffs2_inode(&mut img, 3, 99, 4096, 0, 16, JFFS2_COMPR_NONE, &[0xde; 16]);
    img[corrupt_start + 68] ^= 0xff; // breaks data_crc so this v99 node must be ignored!

    push_jffs2_inode(&mut img, 3, 2, 4096, 0x800, 16, JFFS2_COMPR_NONE, &[0x42; 16]);
    push_jffs2_inode(&mut img, 3, 3, 4096, 0x900, 0x40, JFFS2_COMPR_ZERO, &[]);
    push_jffs2_inode(&mut img, 3, 4, 4096, 0x940, 8, JFFS2_COMPR_RTIME, &rtime_in);

    // Pad partition to >= 4096B
    if img.len() < 8192 {
        img.resize(8192, 0xff);
    }

    let extracted = extract_jffs2_file(&img, "caldata").expect("extract caldata");
    let mut expected = expected_dynamic_eeprom_4k();
    expected[0x800..0x810].fill(0x42);
    expected[0x900..0x940].fill(0x00);
    expected[0x940..0x948].copy_from_slice(b"AAAAAAAB");
    assert_eq!(extracted, expected);

    // Extract via extract_caldata_from_buffer with placeholder MAC patching
    let base_mac = [0x34, 0x6b, 0x5b, 0x10, 0x20, 0x30];
    let (cal, kind, logs) =
        extract_caldata_from_buffer(&img, "caldata", || Some(base_mac)).unwrap();
    assert_eq!(kind, ExtractKind::Jffs2);
    assert_eq!(logs.len(), 2);
    assert_eq!(
        &cal[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6],
        &derive_la_mac(base_mac, 16)
    );
    assert_eq!(
        &cal[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6],
        &derive_la_mac(base_mac, 32)
    );
}

#[test]
fn paramtag_alternate_5g_is_validated_and_never_overrides_primary() {
    fn tag(buf: &mut Vec<u8>, id: u16, mac: [u8; 6]) {
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&[6, 0, 6, 0]);
        buf.extend_from_slice(&mac);
    }
    let mut batch = b"TAGH0201".to_vec();
    batch.resize(20, 0);
    let band0 = [2, 1, 2, 3, 4, 1];
    let primary = [2, 1, 2, 3, 4, 2];
    let alt = [2, 1, 2, 3, 4, 4];
    tag(&mut batch, 0x0100, [2, 1, 2, 3, 4, 0]);
    tag(&mut batch, 0x0101, band0);
    for bad in [[0; 6], [0xff; 6], [1, 2, 3, 4, 5, 6], [0, 12, 67, 1, 2, 3]] {
        let mut buf = batch.clone();
        tag(&mut buf, 0x0104, bad);
        assert_eq!(parse_tagh0201_wifi_macs(&buf), (Some(band0), None));
    }
    tag(&mut batch, 0x0104, alt);
    let mut eeprom = [0xff; 16];
    apply_paramtag_wifi_macs(&mut eeprom, &batch);
    assert_eq!(eeprom[4..10], band0);
    assert_eq!(eeprom[10..16], alt);
    tag(&mut batch, 0x0102, primary);
    assert_eq!(parse_tagh0201_wifi_macs(&batch).1, Some(primary));
    tag(&mut batch, 0x0104, alt);
    assert_eq!(parse_tagh0201_wifi_macs(&batch).1, Some(primary));
}

#[test]
fn caldata_read_stops_at_partition_limit() {
    use zte_hw_utils::caldata::sys::{slurp_readonly, MAX_WLAN_PART_BYTES};
    let path = std::env::temp_dir().join(format!("zte-cal-limit-{}", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(MAX_WLAN_PART_BYTES as u64 + 1).unwrap();
    let buf = slurp_readonly(path.to_str().unwrap()).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(buf.len(), MAX_WLAN_PART_BYTES);
}

#[test]
fn test_jffs2_wlan_paramtag_wifi_macs_override_placeholder() {
    let mut img = Vec::new();
    push_jffs2_dirent(&mut img, 1, 3, "caldata");
    let dyn_z = decode_hex(ZLIB_DYNAMIC_EEPROM_HEX);
    push_jffs2_inode(&mut img, 3, 1, 4096, 0, 4096, JFFS2_COMPR_ZLIB, &dyn_z);

    // Build a TAGH0201 paramtag carrying factory Wi-Fi MAC tags 0x0101 (257) and 0x0102 (258).
    let mut ptag = Vec::new();
    ptag.extend_from_slice(b"TAGH0201");
    ptag.extend_from_slice(&[0u8; 12]);
    ptag.extend_from_slice(&257u16.to_le_bytes());
    ptag.extend_from_slice(&6u16.to_le_bytes());
    ptag.extend_from_slice(&6u16.to_le_bytes());
    ptag.extend_from_slice(&[0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x01]);
    ptag.extend_from_slice(&258u16.to_le_bytes());
    ptag.extend_from_slice(&6u16.to_le_bytes());
    ptag.extend_from_slice(&6u16.to_le_bytes());
    ptag.extend_from_slice(&[0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x02]);

    assert_eq!(
        parse_tagh0201_wifi_macs(&ptag),
        (
            Some([0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x01]),
            Some([0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x02]),
        )
    );

    push_jffs2_dirent(&mut img, 1, 4, "paramtag");
    push_jffs2_inode(
        &mut img,
        4,
        1,
        ptag.len() as u32,
        0,
        ptag.len() as u32,
        JFFS2_COMPR_NONE,
        &ptag,
    );
    if img.len() < 8192 {
        img.resize(8192, 0xff);
    }

    // Even when a different base_mac is offered, wlan:/paramtag 0x0101/0x0102 take priority.
    let base_mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
    let (cal, kind, logs) =
        extract_caldata_from_buffer(&img, "caldata", || Some(base_mac)).unwrap();
    assert_eq!(kind, ExtractKind::Jffs2);
    assert_eq!(&cal[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6], &[0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x01]);
    assert_eq!(&cal[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6], &[0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x02]);
    assert_eq!(logs.len(), 2);

    // Direct apply_paramtag_wifi_macs helper check
    let mut raw = vec![0u8; 64];
    let p_logs = apply_paramtag_wifi_macs(&mut raw, &ptag);
    assert_eq!(p_logs.len(), 2);
    assert_eq!(&raw[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6], &[0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x01]);
    assert_eq!(&raw[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6], &[0x34, 0x6b, 0x5b, 0xaa, 0x11, 0x02]);
}

#[test]
fn test_jffs2_fallback_to_mt7916_eeprom_bin() {
    let mut img = Vec::new();
    push_jffs2_dirent(&mut img, 1, 7, "MT7916_EEPROM.bin");
    let dyn_z = decode_hex(ZLIB_DYNAMIC_EEPROM_HEX);
    push_jffs2_inode(&mut img, 7, 1, 4096, 0, 4096, JFFS2_COMPR_ZLIB, &dyn_z);
    img.resize(8192, 0xff);

    let (cal, kind, _) = extract_caldata_from_buffer(&img, "caldata", || None).unwrap();
    assert_eq!(kind, ExtractKind::Jffs2);
    assert_eq!(cal.len(), 4096);
    assert!(is_mtk_eeprom_magic(&cal));
}

#[test]
fn test_raw_eeprom_magic_sizing_and_tagh0201_mac() {
    assert!(is_mtk_eeprom_magic(&[0x16, 0x79, 0x00, 0x00]));
    assert!(is_mtk_eeprom_magic(&[0x15, 0x79, 0x00, 0x00]));
    assert!(is_mtk_eeprom_magic(&[0x81, 0x79, 0x00, 0x00]));
    assert!(is_mtk_eeprom_magic(&[0x86, 0x79, 0x00, 0x00]));
    assert!(!is_mtk_eeprom_magic(&[0x00, 0x00, 0x00, 0x00]));
    assert!(!is_mtk_eeprom_magic(&[0x16, 0x79]));

    // Raw 0x0a0000 partition with data only in first 4096B -> trimmed to 0x030000
    let mut part = vec![0xffu8; MT7916_STD_A0K_SIZE];
    part[0] = 0x16;
    part[1] = 0x79;
    part[4095] = 0x12;
    assert_eq!(compute_raw_eeprom_len(&part), MT7916_STD_30K_SIZE);
    // Data beyond 0x030000 -> kept at 0x0a0000
    part[MT7916_STD_30K_SIZE + 10] = 0x55;
    assert_eq!(compute_raw_eeprom_len(&part), MT7916_STD_A0K_SIZE);

    // Placeholder MAC detection & LA derivation
    assert!(eeprom_mac_is_placeholder(&[0, 0, 0, 0, 0, 0]));
    assert!(eeprom_mac_is_placeholder(&[0xff; 6]));
    assert!(eeprom_mac_is_placeholder(&[0x01, 0x22, 0x33, 0x44, 0x55, 0x66]));
    assert!(eeprom_mac_is_placeholder(&[0x00, 0x0c, 0x43, 0x26, 0x60, 0x00]));
    assert!(!eeprom_mac_is_placeholder(&[0x34, 0x6b, 0x5b, 0x01, 0x02, 0x03]));

    assert_eq!(
        derive_la_mac([0x34, 0x6b, 0x5b, 0x00, 0x00, 0xf0], 16),
        [0x36, 0x6b, 0x5b, 0x00, 0x01, 0x00]
    );
    assert_eq!(
        parse_sysfs_mac("34:6b:5b:01:02:03\n"),
        Some([0x34, 0x6b, 0x5b, 0x01, 0x02, 0x03])
    );
    assert_eq!(parse_sysfs_mac("ff:ff:ff:ff:ff:ff\n"), None);

    // TAGH0201 parser with 2-byte padding resync + alt (32769) + primary (256)
    let mut tags = vec![0xffu8; 16];
    tags.extend_from_slice(b"TAGH0201");
    tags.extend_from_slice(&[0u8; 12]); // total 20B header
    // Alt tag 32769 (len=6, mirror=6)
    tags.extend_from_slice(&32769u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    // 2 alignment pad bytes before next TLV
    tags.extend_from_slice(&[0x00, 0x00]);
    // Primary tag 256 (len=6, mirror=6)
    tags.extend_from_slice(&256u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&[0x34, 0x6b, 0x5b, 0xaa, 0xbb, 0xcc]);

    assert_eq!(
        parse_tagh0201_mac(&tags),
        Some([0x34, 0x6b, 0x5b, 0xaa, 0xbb, 0xcc])
    );

    // Non-placeholder MACs must NOT be overwritten
    let mut keep_buf = vec![0u8; 64];
    keep_buf[4..10].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x11, 0x22, 0x33]);
    keep_buf[10..16].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x44, 0x55, 0x66]);
    let logs = maybe_patch_placeholder_mac(&mut keep_buf, || Some([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]));
    assert!(logs.is_empty());
    assert_eq!(&keep_buf[4..10], &[0x34, 0x6b, 0x5b, 0x11, 0x22, 0x33]);
}

#[test]
fn test_cli_arg_parsing_and_end_to_end_files() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    assert_eq!(
        parse_args(&s(&["zte-wlan-caldata"])),
        Err(ArgError::MissingOutput)
    );
    assert_eq!(
        parse_args(&s(&["zte-wlan-caldata", "-x"])),
        Err(ArgError::Usage)
    );
    let parsed = parse_args(&s(&[
        "zte-wlan-caldata",
        "-i/tmp/in.bin",
        "-n",
        "custom",
        "-o",
        "/tmp/out.bin",
        "-e/tmp/e4k.bin",
    ]))
    .unwrap();
    assert_eq!(parsed.in_path.as_deref(), Some("/tmp/in.bin"));
    assert_eq!(parsed.jffs2_name, "custom");
    assert_eq!(parsed.out_path.as_deref(), Some("/tmp/out.bin"));
    assert_eq!(parsed.mt76_eeprom_path.as_deref(), Some("/tmp/e4k.bin"));

    // End-to-end atomic extraction on real temp files
    let base: PathBuf = std::env::temp_dir();
    let pid = std::process::id();
    let in_p = base.join(format!("zte_cal_in_{pid}.bin"));
    let out_p = base.join(format!("zte_cal_full_{pid}.bin"));
    let e4k_p = base.join(format!("zte_cal_4k_{pid}.bin"));

    let mut raw = vec![0xffu8; 8192];
    raw[0] = 0x16;
    raw[1] = 0x79;
    raw[4..10].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x12, 0x34, 0x56]);
    raw[10..16].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x12, 0x34, 0x57]);
    raw[5000] = 0xab;
    std::fs::write(&in_p, &raw).unwrap();

    let rc = main_zte_wlan_caldata(&s(&[
        "zte-wlan-caldata",
        "-i",
        in_p.to_str().unwrap(),
        "-o",
        out_p.to_str().unwrap(),
        "-e",
        e4k_p.to_str().unwrap(),
    ]));
    assert_eq!(rc, 0);
    assert_eq!(std::fs::read(&out_p).unwrap(), raw);
    assert_eq!(std::fs::read(&e4k_p).unwrap(), &raw[..4096]);

    // Missing output returns 2
    assert_eq!(
        main_zte_wlan_caldata(&s(&["zte-wlan-caldata", "-i", in_p.to_str().unwrap()])),
        2
    );

    let _ = std::fs::remove_file(&in_p);
    let _ = std::fs::remove_file(&out_p);
    let _ = std::fs::remove_file(&e4k_p);
}

#[test]
fn mt7993_uses_complete_jffs2_prefix_only() {
    let mut bytes = vec![0x42; 8192];
    bytes[..2].copy_from_slice(&[0x93, 0x79]);
    assert!(is_mtk_eeprom_magic(&bytes));
    assert!(extract_caldata_from_buffer(&bytes, "caldata", || None).is_none());
    for size in [7679, 7680, 8192] {
        let mut img = vec![0xff; 4096];
        push_jffs2_dirent(&mut img, 1, 7, "caldata");
        push_jffs2_inode(
            &mut img,
            7,
            1,
            size,
            0,
            size,
            JFFS2_COMPR_NONE,
            &bytes[..size as usize],
        );
        let result = extract_caldata_from_buffer(&img, "caldata", || None);
        if size < 7680 {
            assert!(result.is_none());
        } else {
            let (buf, kind, _) = result.unwrap();
            assert_eq!(kind, ExtractKind::Jffs2);
            assert_eq!(buf, &bytes[..size as usize]);
            assert_eq!(
                zte_hw_utils::caldata::eeprom::mt76_eeprom_len(&buf),
                Some(7680)
            );
        }
    }
}

fn push_jffs2_dirent_pino(
    img: &mut Vec<u8>,
    pino: u32,
    version: u32,
    ino: u32,
    dtype: u8,
    name: &str,
) {
    let nb = name.as_bytes();
    let totlen = (40 + nb.len()) as u32;
    let mut node = vec![0u8; totlen as usize];
    node[0..2].copy_from_slice(&JFFS2_MAGIC_BITMASK.to_le_bytes());
    node[2..4].copy_from_slice(&JFFS2_NODETYPE_DIRENT.to_le_bytes());
    node[4..8].copy_from_slice(&totlen.to_le_bytes());
    let hdr_crc = jffs2_crc32(&node[0..8]);
    node[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
    node[12..16].copy_from_slice(&pino.to_le_bytes());
    node[16..20].copy_from_slice(&version.to_le_bytes());
    node[20..24].copy_from_slice(&ino.to_le_bytes());
    node[28] = nb.len() as u8;
    node[29] = dtype;
    let node_crc = jffs2_crc32(&node[0..32]);
    let name_crc = jffs2_crc32(nb);
    node[32..36].copy_from_slice(&node_crc.to_le_bytes());
    node[36..40].copy_from_slice(&name_crc.to_le_bytes());
    node[40..].copy_from_slice(nb);

    img.extend_from_slice(&node);
    while img.len() % 4 != 0 {
        img.push(0xff);
    }
}

fn make_tagh0201(tags: &[(u16, [u8; 6])]) -> Vec<u8> {
    let mut buf = b"TAGH0201".to_vec();
    buf.resize(20, 0);
    for &(id, mac) in tags {
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&6u16.to_le_bytes());
        buf.extend_from_slice(&6u16.to_le_bytes());
        buf.extend_from_slice(&mac);
    }
    buf
}

fn make_temp_root(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "zte_caldata_{tag}_{}_{}",
        std::process::id(),
        nonce
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn install_mock_mtd(root: &Path, idx: usize, name: &str, data: &[u8]) {
    let sys_mtd = root.join(format!("sys/class/mtd/mtd{idx}"));
    let dev_dir = root.join("dev");
    fs::create_dir_all(&sys_mtd).unwrap();
    fs::create_dir_all(&dev_dir).unwrap();
    fs::write(sys_mtd.join("name"), format!("{name}\n")).unwrap();
    fs::write(dev_dir.join(format!("mtd{idx}")), data).unwrap();
}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external dependencies) for golden fixture verification.
fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

#[test]
fn test_external_paramtag_fallback_0101_0102_0104_before_la_mac() {
    assert!(is_factory_mac(&[0xd8, 0xb2, 0xaa, 0x11, 0x22, 0x33]));
    assert!(!is_factory_mac(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
    assert!(!is_factory_mac(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]));
    assert!(!is_factory_mac(&[0x00, 0x0c, 0x43, 0x00, 0x00, 0x01]));

    // Build MT7993 JFFS2 image WITHOUT wlan:/paramtag and WITH placeholder MACs.
    let mut raw_ee = vec![0x55u8; 7680];
    raw_ee[0..2].copy_from_slice(&[0x93, 0x79]);
    raw_ee[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6].copy_from_slice(&[0x00, 0x0c, 0x43, 0x11, 0x22, 0x33]);
    raw_ee[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6].copy_from_slice(&[0x00; 6]);
    assert!(!eeprom_has_factory_macs(&raw_ee));

    let mut img = vec![0xffu8; 64];
    push_jffs2_dirent(&mut img, 1, 3, "caldata");
    push_jffs2_inode(&mut img, 3, 1, 7680, 0, 7680, JFFS2_COMPR_NONE, &raw_ee);
    img.resize(16384, 0xff);

    let ext_mac0 = [0xd8, 0xb2, 0xaa, 0x10, 0x20, 0x01];
    let ext_mac1_alt = [0xd8, 0xb2, 0xaa, 0x10, 0x20, 0x04];
    let ext_ptag = make_tagh0201(&[(0x0101, ext_mac0), (0x0104, ext_mac1_alt)]);

    // External paramtag (0x0101 + 0x0104) MUST take precedence over derived LA MACs.
    let base_mac = [0x34, 0x6b, 0x5b, 0xaa, 0xbb, 0xcc];
    let (cal, kind, logs) = extract_caldata_from_buffer_with_paramtag(
        &img,
        "caldata",
        || Some((ext_ptag.clone(), "/tagparam/paramtag".to_string())),
        || Some(base_mac),
    )
    .unwrap();
    assert_eq!(kind, ExtractKind::Jffs2);
    assert!(eeprom_has_factory_macs(&cal));
    assert_eq!(&cal[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6], &ext_mac0);
    assert_eq!(&cal[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6], &ext_mac1_alt);
    assert!(logs.iter().all(|l| !l.contains("seeded Band")));

    // Partial wlan:/paramtag (only 0x0101) leaves Band 1 invalid -> external paramtag fills ONLY Band 1.
    let wlan_mac0 = [0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03];
    let wlan_ptag = make_tagh0201(&[(0x0101, wlan_mac0)]);
    let mut img_partial = vec![0xffu8; 64];
    push_jffs2_dirent(&mut img_partial, 1, 3, "caldata");
    push_jffs2_inode(&mut img_partial, 3, 1, 7680, 0, 7680, JFFS2_COMPR_NONE, &raw_ee);
    push_jffs2_dirent(&mut img_partial, 1, 4, "paramtag");
    push_jffs2_inode(
        &mut img_partial,
        4,
        1,
        wlan_ptag.len() as u32,
        0,
        wlan_ptag.len() as u32,
        JFFS2_COMPR_NONE,
        &wlan_ptag,
    );
    img_partial.resize(16384, 0xff);

    let ext_mac0_ignored = [0x22, 0x33, 0x44, 0x55, 0x66, 0x01];
    let ext_mac1_primary = [0x22, 0x33, 0x44, 0x55, 0x66, 0x02];
    let ext_ptag2 = make_tagh0201(&[(0x0101, ext_mac0_ignored), (0x0102, ext_mac1_primary)]);
    let (cal2, _, _) = extract_caldata_from_buffer_with_paramtag(
        &img_partial,
        "caldata",
        || Some((ext_ptag2, "mtd:parameter tags:/paramtag".to_string())),
        || Some(base_mac),
    )
    .unwrap();
    assert_eq!(&cal2[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6], &wlan_mac0);
    assert_eq!(&cal2[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6], &ext_mac1_primary);

    // End-to-end rootfs lookup priority: /tagparam/paramtag -> mtd:"parameter tags":/paramtag
    // -> mtd:"parameter-tags":/tagparam/paramtag.
    let root = make_temp_root("ext_ptag");
    install_mock_mtd(&root, 2, "wlan", &img);

    // Case 1: nested tagparam/paramtag inside mtd:"parameter-tags"
    let m0_nested = [0x40, 0x50, 0x60, 0x01, 0x02, 0x03];
    let m1_nested = [0x40, 0x50, 0x60, 0x01, 0x02, 0x04];
    let ptag_nested = make_tagh0201(&[(0x0101, m0_nested), (0x0104, m1_nested)]);
    let mut pt_jffs2 = vec![0xffu8; 32];
    push_jffs2_dirent_pino(&mut pt_jffs2, 1, 1, 10, 4, "tagparam"); // DT_DIR
    push_jffs2_dirent_pino(&mut pt_jffs2, 10, 1, 11, 8, "paramtag"); // DT_REG
    push_jffs2_inode(
        &mut pt_jffs2,
        11,
        1,
        ptag_nested.len() as u32,
        0,
        ptag_nested.len() as u32,
        JFFS2_COMPR_NONE,
        &ptag_nested,
    );
    pt_jffs2.resize(4096, 0xff);
    install_mock_mtd(&root, 3, "parameter-tags", &pt_jffs2);

    fs::create_dir_all(root.join("tmp/sysinfo")).unwrap();
    fs::write(root.join("tmp/sysinfo/board_name"), "zte,g100p-17n6\n").unwrap();
    assert_eq!(cmd_preinit_with_guards(Some(&root), false, false), 0);
    let staged = fs::read(root.join("lib/firmware").join(MT7993_FW_17N6)).unwrap();
    assert_eq!(staged.len(), 7680);
    assert_eq!(&staged[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6], &m0_nested);
    assert_eq!(&staged[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6], &m1_nested);

    // Case 2: /tagparam/paramtag overrides mtd:"parameter-tags" when present
    fs::remove_file(root.join("lib/firmware").join(MT7993_FW_17N6)).unwrap();
    fs::create_dir_all(root.join("tagparam")).unwrap();
    let m0_file = [0x88, 0x99, 0xaa, 0x11, 0x22, 0x01];
    let m1_file = [0x88, 0x99, 0xaa, 0x11, 0x22, 0x02];
    fs::write(
        root.join("tagparam/paramtag"),
        make_tagh0201(&[(0x0101, m0_file), (0x0102, m1_file)]),
    )
    .unwrap();
    assert_eq!(cmd_preinit_with_guards(Some(&root), false, false), 0);
    let staged2 = fs::read(root.join("lib/firmware").join(MT7993_FW_17N6)).unwrap();
    assert_eq!(&staged2[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6], &m0_file);
    assert_eq!(&staged2[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6], &m1_file);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_preinit_mt7993_and_mt791x_staging_and_guards() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    // CLI subcommand parser checks
    assert_eq!(
        parse_cmd(&s(&["zte-wlan-caldata", "preinit"])),
        Ok(CaldataCmd::Preinit { root: None })
    );
    assert_eq!(
        parse_cmd(&s(&["zte-wlan-caldata", "preinit", "--root", "/tmp/r"])),
        Ok(CaldataCmd::Preinit {
            root: Some(PathBuf::from("/tmp/r"))
        })
    );
    assert_eq!(
        parse_cmd(&s(&["zte-wlan-caldata", "preinit", "--bad"])),
        Err(ArgError::Usage)
    );
    assert_eq!(
        parse_cmd(&s(&[
            "zte-wlan-caldata",
            "hotplug-fw",
            "--firmware",
            MT7993_FW_17N3,
            "--devpath",
            "devices/platform/test",
            "--no-rom-fallback",
        ])),
        Ok(CaldataCmd::HotplugFw {
            firmware: MT7993_FW_17N3.to_string(),
            devpath: Some("devices/platform/test".to_string()),
            root: None,
            rom_fallback: false,
        })
    );
    assert_eq!(
        parse_cmd(&s(&["zte-wlan-caldata", "hotplug-fw"])),
        Err(ArgError::Usage)
    );

    // 1. MT7993 boards via /proc/device-tree/compatible and guards
    let mut raw_7993 = vec![0x33u8; 8000];
    raw_7993[0..2].copy_from_slice(&[0x93, 0x79]);
    raw_7993[4..10].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0x01]);
    raw_7993[10..16].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0x02]);
    let mut img_7993 = vec![0xffu8; 32];
    push_jffs2_dirent(&mut img_7993, 1, 5, "caldata");
    push_jffs2_inode(&mut img_7993, 5, 1, 8000, 0, 8000, JFFS2_COMPR_NONE, &raw_7993);
    img_7993.resize(16384, 0xff);

    for (board, expected_fw) in [
        ("zte,g100s-17n3", MT7993_FW_17N3),
        ("zte,zxen-g100s-17n3", MT7993_FW_17N3),
        ("zte,g100p-17n3-256m", MT7993_FW_17N3),
        ("zte,g100p-17n6", MT7993_FW_17N6),
    ] {
        let root = make_temp_root("preinit_7993");
        fs::create_dir_all(root.join("proc/device-tree/chosen")).unwrap();
        fs::write(
            root.join("proc/device-tree/compatible"),
            format!("{board}\0zte,zx279133\0"),
        )
        .unwrap();
        install_mock_mtd(&root, 4, "wlan", &img_7993);

        // Failsafe, initramfs, and initrd-start guards must skip without staging.
        assert_eq!(cmd_preinit_with_guards(Some(&root), true, false), 0);
        assert_eq!(cmd_preinit_with_guards(Some(&root), false, true), 0);
        let initrd = root.join("proc/device-tree/chosen/linux,initrd-start");
        fs::write(&initrd, b"\x00\x00\x00\x00").unwrap();
        assert_eq!(cmd_preinit_with_guards(Some(&root), false, false), 0);
        let dst = root.join("lib/firmware").join(expected_fw);
        assert!(!dst.exists());
        fs::remove_file(&initrd).unwrap();

        // Normal CLI preinit stages 7680 B exact EEPROM.
        let rc = main_zte_wlan_caldata(&s(&[
            "zte-wlan-caldata",
            "preinit",
            "--root",
            root.to_str().unwrap(),
        ]));
        assert_eq!(rc, 0);
        assert_eq!(fs::read(&dst).unwrap(), &raw_7993[..7680]);

        // Removing MTD still succeeds on second preinit via valid cache fast path.
        fs::remove_file(root.join("dev/mtd4")).unwrap();
        assert_eq!(cmd_preinit_with_guards(Some(&root), false, false), 0);

        let _ = fs::remove_dir_all(&root);
    }

    // 2. MT7916 (0x14c3:0x7906) & MT7915 (0x14c3:0x7915) PCI auto-detection
    for (pci_dev, magic, expected_files) in [
        (
            "0x7906",
            [0x16u8, 0x79],
            vec!["mediatek/mt7916_eeprom.bin"],
        ),
        (
            "0x7915",
            [0x15u8, 0x79],
            vec![
                "mediatek/mt7915_eeprom.bin",
                "mediatek/mt7915_eeprom_dbdc.bin",
            ],
        ),
    ] {
        let root = make_temp_root("preinit_791x");
        let pci = root.join("sys/bus/pci/devices/0000:01:00.0");
        fs::create_dir_all(&pci).unwrap();
        fs::write(pci.join("vendor"), "0x14c3\n").unwrap();
        fs::write(pci.join("device"), format!("{pci_dev}\n")).unwrap();

        let mut raw = vec![0x77u8; 8192];
        raw[0..2].copy_from_slice(&magic);
        raw[4..10].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x01, 0x02, 0x03]);
        raw[10..16].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x01, 0x02, 0x04]);
        install_mock_mtd(&root, 1, "wlan", &raw);

        assert_eq!(cmd_preinit_with_guards(Some(&root), false, false), 0);
        for rel in expected_files {
            let staged = fs::read(root.join("lib/firmware").join(rel)).unwrap();
            assert_eq!(staged.len(), 4096);
            assert_eq!(&staged[..2], &magic);
            assert_eq!(&staged, &raw[..4096]);
        }
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn test_hotplug_fw_mt7993_mt7916_qcn9274_sysfs_and_rom_fallback() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let root = make_temp_root("hotplug_fw");
    fs::create_dir_all(root.join("tmp/sysinfo")).unwrap();
    fs::write(root.join("tmp/sysinfo/board_name"), "zte,g100s-17n3\n").unwrap();

    // Unsafe traversal path must fail closed
    assert_eq!(cmd_hotplug_fw("../etc/passwd", None, Some(&root), true), 1);

    // Mismatched board/firmware pair exits 0 without writing anything
    assert_eq!(cmd_hotplug_fw(MT7993_FW_17N6, None, Some(&root), true), 0);
    assert!(!root.join("lib/firmware").join(MT7993_FW_17N6).exists());

    // ROM fallback via /sys/$DEVPATH/{loading,data} when mtd:wlan is absent
    let rom_bytes = vec![0x93u8, 0x79, 0xaa, 0xbb, 0xcc, 0xdd];
    let rom_path = root.join("lib/firmware/mediatek/mt7996/mt7990_eeprom_2i5i.bin");
    fs::create_dir_all(rom_path.parent().unwrap()).unwrap();
    fs::write(&rom_path, &rom_bytes).unwrap();
    let dev_sys = root.join("sys/devices/platform/mt7996/firmware/mt7996");
    fs::create_dir_all(&dev_sys).unwrap();

    // With --no-rom-fallback: fails with rc=1 and does not touch sysfs
    assert_eq!(
        cmd_hotplug_fw(
            MT7993_FW_17N3,
            Some("devices/platform/mt7996/firmware/mt7996"),
            Some(&root),
            false,
        ),
        1
    );
    assert!(!dev_sys.join("data").exists());

    // With ROM fallback enabled: loads ROM image into sysfs data and writes loading=0
    let rc = main_zte_wlan_caldata(&s(&[
        "zte-wlan-caldata",
        "hotplug-fw",
        "--firmware",
        MT7993_FW_17N3,
        "--devpath",
        "devices/platform/mt7996/firmware/mt7996",
        "--root",
        root.to_str().unwrap(),
    ]));
    assert_eq!(rc, 0);
    assert_eq!(fs::read(dev_sys.join("data")).unwrap(), rom_bytes);
    assert_eq!(fs::read_to_string(dev_sys.join("loading")).unwrap(), "0\n");

    // QCN9274 cal-pci-*.bin / board.bin / regdb.bin from JFFS2 mtd:wifi
    let qcn_cal = b"QCN9274_CAL_PAYLOAD_1234";
    let qcn_bdf = b"QCN9274_BDF_PAYLOAD_5678";
    let qcn_reg = b"QCN9274_REGDB_9999";
    let mut wifi_img = vec![0xffu8; 32];
    push_jffs2_dirent_pino(&mut wifi_img, 1, 1, 20, 4, "qcn9224");
    push_jffs2_dirent_pino(&mut wifi_img, 20, 1, 21, 8, "caldata.bin");
    push_jffs2_inode(
        &mut wifi_img,
        21,
        1,
        qcn_cal.len() as u32,
        0,
        qcn_cal.len() as u32,
        JFFS2_COMPR_NONE,
        qcn_cal,
    );
    push_jffs2_dirent_pino(&mut wifi_img, 1, 1, 22, 8, "bdwlan.bin");
    push_jffs2_inode(
        &mut wifi_img,
        22,
        1,
        qcn_bdf.len() as u32,
        0,
        qcn_bdf.len() as u32,
        JFFS2_COMPR_NONE,
        qcn_bdf,
    );
    push_jffs2_dirent_pino(&mut wifi_img, 1, 1, 23, 4, "wlan");
    push_jffs2_dirent_pino(&mut wifi_img, 23, 1, 24, 8, "regdb.bin");
    push_jffs2_inode(
        &mut wifi_img,
        24,
        1,
        qcn_reg.len() as u32,
        0,
        qcn_reg.len() as u32,
        JFFS2_COMPR_NONE,
        qcn_reg,
    );
    wifi_img.resize(4096, 0xff);
    install_mock_mtd(&root, 6, "wifi", &wifi_img);

    let fw_cal = "ath12k/QCN9274/hw2.0/cal-pci-0000:01:00.0.bin";
    let fw_bdf = "ath12k/QCN9274/hw2.0/board.bin";
    let fw_reg = "ath12k/QCN9274/hw2.0/regdb.bin";
    assert_eq!(cmd_hotplug_fw(fw_cal, None, Some(&root), true), 0);
    assert_eq!(cmd_hotplug_fw(fw_bdf, None, Some(&root), true), 0);
    assert_eq!(cmd_hotplug_fw(fw_reg, None, Some(&root), true), 0);
    assert_eq!(fs::read(root.join("lib/firmware").join(fw_cal)).unwrap(), qcn_cal);
    assert_eq!(fs::read(root.join("lib/firmware").join(fw_bdf)).unwrap(), qcn_bdf);
    assert_eq!(fs::read(root.join("lib/firmware").join(fw_reg)).unwrap(), qcn_reg);

    // MT7916 4096-byte hotplug-fw extraction
    let mut raw_7916 = vec![0x66u8; 4096];
    raw_7916[0..2].copy_from_slice(&[0x16, 0x79]);
    raw_7916[4..10].copy_from_slice(&[0x34, 0x6b, 0x5b, 0xaa, 0xbb, 0x01]);
    raw_7916[10..16].copy_from_slice(&[0x34, 0x6b, 0x5b, 0xaa, 0xbb, 0x02]);
    install_mock_mtd(&root, 5, "wlan", &raw_7916);
    assert_eq!(
        cmd_hotplug_fw("mediatek/mt7916_eeprom.bin", None, Some(&root), true),
        0
    );
    assert_eq!(
        fs::read(root.join("lib/firmware/mediatek/mt7916_eeprom.bin")).unwrap(),
        raw_7916
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_mt7993_sha256_golden_fixture() {
    // Sanity-check pure-Rust SHA-256 against NIST FIPS 180-4 "abc" vector.
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Build deterministic 8000-byte MT7993 fixture with placeholder MACs, multi-fragment JFFS2
    // (NONE + NONE + ZERO override at 0x400..0x420), and external paramtag (0x0101 + 0x0104).
    let mut raw = vec![0xeeu8; 8000];
    raw[0..4].copy_from_slice(&[0x93, 0x79, 0x00, 0x01]);
    raw[4..10].copy_from_slice(&[0x00, 0x0c, 0x43, 0x26, 0x60, 0x00]);
    raw[10..16].copy_from_slice(&[0x00; 6]);
    for (i, b) in raw.iter_mut().enumerate().take(7680).skip(16) {
        *b = ((i * 37 + 13) & 0xff) as u8;
    }

    let mut wlan_img = vec![0xffu8; 64];
    push_jffs2_dirent(&mut wlan_img, 1, 9, "caldata");
    push_jffs2_inode(&mut wlan_img, 9, 1, 8000, 0, 4096, JFFS2_COMPR_NONE, &raw[..4096]);
    push_jffs2_inode(
        &mut wlan_img,
        9,
        2,
        8000,
        4096,
        3904,
        JFFS2_COMPR_NONE,
        &raw[4096..8000],
    );
    push_jffs2_inode(&mut wlan_img, 9, 3, 8000, 0x400, 0x20, JFFS2_COMPR_ZERO, &[]);
    wlan_img.resize(16384, 0xff);

    let ptag = make_tagh0201(&[
        (0x0101, [0xd8, 0xb2, 0xaa, 0x11, 0x22, 0x33]),
        (0x0104, [0xd8, 0xb2, 0xaa, 0x11, 0x22, 0x34]),
    ]);

    let root = make_temp_root("golden_sha256");
    fs::create_dir_all(root.join("tmp/sysinfo")).unwrap();
    fs::write(root.join("tmp/sysinfo/board_name"), "zte,g100s-17n3\n").unwrap();
    fs::create_dir_all(root.join("tagparam")).unwrap();
    fs::write(root.join("tagparam/paramtag"), &ptag).unwrap();
    install_mock_mtd(&root, 2, "wlan", &wlan_img);

    assert_eq!(cmd_hotplug_fw(MT7993_FW_17N3, None, Some(&root), true), 0);
    let staged = fs::read(root.join("lib/firmware").join(MT7993_FW_17N3)).unwrap();
    assert_eq!(staged.len(), 7680);
    assert_eq!(
        sha256_hex(&staged),
        "5c834c440c54a84c26cd97365edba4ddcc128601041277700a916821f2bc286f"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_jffs2_crc32_corruption_and_nested_paths_and_unlink() {
    // 1. Corrupt hdr_crc in a leading node: scanner resyncs (+4B) and extracts subsequent valid file.
    let payload = b"VALID_AFTER_CORRUPT_HDR";
    let mut img = Vec::new();
    let bad_hdr_pos = img.len();
    push_jffs2_dirent(&mut img, 99, 999, "caldata");
    img[bad_hdr_pos + 8] ^= 0xff; // corrupt hdr_crc

    push_jffs2_dirent(&mut img, 1, 5, "caldata");
    // Corrupt higher-version dirent node_crc (must be skipped!)
    let bad_node_crc_pos = img.len();
    push_jffs2_dirent(&mut img, 2, 6, "caldata");
    img[bad_node_crc_pos + 32] ^= 0x01; // corrupt node_crc

    // Corrupt higher-version dirent name_crc (must be skipped!)
    let bad_name_crc_pos = img.len();
    push_jffs2_dirent(&mut img, 3, 7, "caldata");
    img[bad_name_crc_pos + 36] ^= 0x01; // corrupt name_crc

    // Valid inode v1 + corrupt inode v2 (bad node_crc) + corrupt inode v3 (bad data_crc)
    push_jffs2_inode(
        &mut img,
        5,
        1,
        payload.len() as u32,
        0,
        payload.len() as u32,
        JFFS2_COMPR_NONE,
        payload,
    );
    let bad_ino_hdr = img.len();
    push_jffs2_inode(&mut img, 5, 2, 23, 0, 4, JFFS2_COMPR_NONE, b"XXXX");
    img[bad_ino_hdr + 64] ^= 0x80; // corrupt inode node_crc
    let bad_ino_data = img.len();
    push_jffs2_inode(&mut img, 5, 3, 23, 0, 4, JFFS2_COMPR_NONE, b"YYYY");
    img[bad_ino_data + 68] ^= 0x80; // corrupt inode payload (breaks data_crc)

    assert_eq!(extract_jffs2_file(&img, "caldata").unwrap(), payload);

    // 2. If the ONLY inode is corrupt, extraction must return None.
    let mut only_corrupt = Vec::new();
    push_jffs2_dirent(&mut only_corrupt, 1, 5, "caldata");
    let pos = only_corrupt.len();
    push_jffs2_inode(&mut only_corrupt, 5, 1, 8, 0, 8, JFFS2_COMPR_NONE, b"12345678");
    only_corrupt[pos + 68] ^= 0xff;
    assert_eq!(extract_jffs2_file(&only_corrupt, "caldata"), None);

    // 3. Nested path resolution + unlinked dirent (ino == 0 at higher version) returns None.
    let mut nested = Vec::new();
    push_jffs2_dirent_pino(&mut nested, 1, 1, 10, 4, "tagparam");
    push_jffs2_dirent_pino(&mut nested, 10, 1, 11, 8, "paramtag");
    push_jffs2_inode(&mut nested, 11, 1, 6, 0, 6, JFFS2_COMPR_NONE, b"ACTIVE");
    assert_eq!(
        extract_jffs2_file(&nested, "tagparam/paramtag").unwrap(),
        b"ACTIVE"
    );
    // Unlink tagparam/paramtag at version 2 (ino = 0)
    push_jffs2_dirent_pino(&mut nested, 10, 2, 0, 0, "paramtag");
    assert_eq!(extract_jffs2_file(&nested, "tagparam/paramtag"), None);
}

#[test]
fn qcn9274_root_caldata_beats_nested_wlan_caldata_bin() {
    let root = make_temp_root("qcn_root_first");
    let root_cal = b"ROOT_FACTORY_CALDATA_123";
    let nested_cal = b"NESTED_WLAN_CALDATA_BIN";
    let mut wifi_img = vec![0xffu8; 32];
    push_jffs2_dirent_pino(&mut wifi_img, 1, 1, 20, 4, "wlan");
    push_jffs2_dirent_pino(&mut wifi_img, 20, 2, 21, 8, "caldata.bin");
    push_jffs2_inode(
        &mut wifi_img,
        21,
        1,
        nested_cal.len() as u32,
        0,
        nested_cal.len() as u32,
        JFFS2_COMPR_NONE,
        nested_cal,
    );
    push_jffs2_dirent_pino(&mut wifi_img, 1, 1, 22, 8, "caldata");
    push_jffs2_inode(
        &mut wifi_img,
        22,
        1,
        root_cal.len() as u32,
        0,
        root_cal.len() as u32,
        JFFS2_COMPR_NONE,
        root_cal,
    );
    wifi_img.resize(4096, 0xff);
    install_mock_mtd(&root, 7, "wlan", &wifi_img);

    let fw_cal = "ath12k/QCN9274/hw2.0/cal-pci-0000:01:00.0.bin";
    assert_eq!(cmd_hotplug_fw(fw_cal, None, Some(&root), true), 0);
    assert_eq!(
        fs::read(root.join("lib/firmware").join(fw_cal)).unwrap(),
        root_cal
    );
    let _ = fs::remove_dir_all(&root);
}
