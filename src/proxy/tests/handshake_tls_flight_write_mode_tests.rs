use crate::proxy::handshake::parse_tls_records_shape;

fn rec(t: u8, v1: u8, v2: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(t);
    out.push(v1);
    out.push(v2);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[test]
fn parse_tls_records_shape_parses_multiple_records() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&rec(0x16, 0x03, 0x03, &[1, 2, 3]));
    buf.extend_from_slice(&rec(0x14, 0x03, 0x03, &[1]));
    buf.extend_from_slice(&rec(0x17, 0x03, 0x03, &[9, 9, 9, 9]));

    let shape = parse_tls_records_shape(&buf);
    assert_eq!(shape.len(), 3);
    assert_eq!(shape[0].record_type, 0x16);
    assert_eq!(shape[0].version, [0x03, 0x03]);
    assert_eq!(shape[0].len, 3);
    assert_eq!(shape[0].offset, 0);
    assert_eq!(shape[1].record_type, 0x14);
    assert_eq!(shape[1].len, 1);
    assert_eq!(shape[2].record_type, 0x17);
    assert_eq!(shape[2].len, 4);
}

#[test]
fn parse_tls_records_shape_stops_on_truncated_tail() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&rec(0x16, 0x03, 0x03, &[1, 2, 3]));
    // Truncated second record body: header says len=10 but body is shorter.
    buf.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x0A, 0xAA, 0xBB]);

    let shape = parse_tls_records_shape(&buf);
    assert_eq!(shape.len(), 1);
    assert_eq!(shape[0].record_type, 0x16);
}
