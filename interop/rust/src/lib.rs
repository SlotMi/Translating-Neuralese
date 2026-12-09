pub const HEADER_SIZE: usize = 56;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NacpHeader {
    pub version: u8,
    pub opcode: u8,
    pub flags: u16,
    pub sender_id: [u8; 16],
    pub session_id: [u8; 8],
    pub seq_no: u64,
    pub nonce: [u8; 12],
    pub payload_len: u32,
    pub reserved: [u8; 4],
}

impl NacpHeader {
    pub fn unpack(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() != HEADER_SIZE {
            return Err("NACP header must be exactly 56 bytes");
        }
        Ok(Self {
            version: buf[0],
            opcode: buf[1],
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            sender_id: buf[4..20].try_into().unwrap(),
            session_id: buf[20..28].try_into().unwrap(),
            seq_no: u64::from_be_bytes(buf[28..36].try_into().unwrap()),
            nonce: buf[36..48].try_into().unwrap(),
            payload_len: u32::from_be_bytes(buf[48..52].try_into().unwrap()),
            reserved: buf[52..56].try_into().unwrap(),
        })
    }
}
