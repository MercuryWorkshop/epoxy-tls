let encoder = new TextEncoder();

// header values are bytes, and JS has them as strings with one code unit for each byte
export function decodeHeaderValue(buf: Uint8Array): string {
	return Array.from(buf, (x) => String.fromCharCode(x)).join("");
}
export function encodeHeaderValue(val: string): Uint8Array {
	return Uint8Array.from(val, (x) => x.charCodeAt(0));
}

export function encode(buf: string): Uint8Array {
	return encoder.encode(buf);
}

export type EpoxyRawHeaders = Record<string, string[]>;
export type EpoxyResponse = Response & { rawHeaders: EpoxyRawHeaders };
