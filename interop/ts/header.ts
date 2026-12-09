export const HEADER_SIZE = 56;

export interface NACPHeader {
  version: number;
  opcode: number;
  flags: number;
  senderIdHex: string;
  sessionIdHex: string;
  seqNo: bigint;
  nonceHex: string;
  payloadLen: number;
  reservedHex: string;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function unpackHeader(buf: Uint8Array): NACPHeader {
  if (buf.byteLength !== HEADER_SIZE) {
    throw new Error(`Expected ${HEADER_SIZE}-byte NACP header, got ${buf.byteLength}`);
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return {
    version: view.getUint8(0),
    opcode: view.getUint8(1),
    flags: view.getUint16(2, false),
    senderIdHex: toHex(buf.subarray(4, 20)),
    sessionIdHex: toHex(buf.subarray(20, 28)),
    seqNo: view.getBigUint64(28, false),
    nonceHex: toHex(buf.subarray(36, 48)),
    payloadLen: view.getUint32(48, false),
    reservedHex: toHex(buf.subarray(52, 56)),
  };
}
